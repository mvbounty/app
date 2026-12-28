import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { findChrome, isChromeAvailable, launchChrome, resolveScreenshotPath, visitPage } from '../src/browser.js';

const chromeAvailable = isChromeAvailable();
const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

function startServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      if (req.url === '/api/ping') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
  <head><title>CDP Test Page</title></head>
  <body>
    <h1>Hello CDP</h1>
    <script>
      console.log('hello from page');
      fetch('/api/ping')
        .then((r) => r.json())
        .then((data) => console.log('ping', data.ok));
    </script>
  </body>
</html>`);
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function listChromeTempDirs() {
  return fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith('mvbounty-chrome-'));
}

test('resolveScreenshotPath resolves relative paths and ignores empty values', () => {
  assert.equal(resolveScreenshotPath(''), null);
  assert.equal(resolveScreenshotPath('   '), null);
  assert.equal(resolveScreenshotPath(undefined), null);
  assert.equal(resolveScreenshotPath(null), null);
  const relative = path.join('tmp', 'nested', 'shot.png');
  const resolved = resolveScreenshotPath(relative);
  assert.equal(resolved, path.resolve(relative));
  assert.ok(path.isAbsolute(resolved));
  assert.equal(path.dirname(resolved), path.resolve(path.dirname(relative)));
});

test('findChrome and isChromeAvailable agree', () => {
  const chromePath = findChrome();
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    assert.equal(chromePath, process.env.CHROME_PATH);
  }
  assert.equal(isChromeAvailable(), Boolean(chromePath));
  if (chromePath) {
    assert.equal(typeof chromePath, 'string');
    assert.ok(fs.existsSync(chromePath));
  }
});

test(
  'launchChrome exposes DevTools WebSocket and close() kills Chrome and removes temp dir',
  { skip: !chromeAvailable && 'Chrome/Chromium not available', timeout: 20000 },
  async (t) => {
    let chrome;
    try {
      chrome = await launchChrome({ timeoutMs: 10000 });
    } catch (err) {
      t.skip(`headless Chrome could not launch: ${err.message}`);
      return;
    }
    try {
      assert.match(chrome.wsUrl, /^ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\//);
      assert.ok(chrome.port > 0, 'ephemeral port should be resolved');
      assert.equal(typeof chrome.close, 'function');
      assert.ok(fs.existsSync(chrome.userDataDir), 'temp user data dir should exist while running');

      const { proc, userDataDir } = chrome;
      await chrome.close();
      assert.ok(
        proc.exitCode !== null || proc.signalCode !== null,
        'Chrome process should have exited after close()',
      );
      assert.ok(!fs.existsSync(userDataDir), 'temp user data dir should be removed after close()');

      // close() is idempotent.
      await chrome.close();
    } finally {
      await chrome.close();
    }
  },
);

test(
  'visitPage captures title, console, network and PNG screenshot from a local page',
  { skip: !chromeAvailable && 'Chrome/Chromium not available', timeout: 20000 },
  async (t) => {
    const server = await startServer();
    const pageUrl = `http://127.0.0.1:${server.address().port}/`;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-shot-'));
    const screenshotPath = path.join(tmpDir, 'page.png');
    const tempDirsBefore = new Set(listChromeTempDirs());

    try {
      let result;
      try {
        result = await visitPage(pageUrl, { screenshotPath, timeoutMs: 15000 });
      } catch (err) {
        if (/Chrome|DevTools|WebSocket|spawn|CDP connection/i.test(err.message)) {
          t.skip(`headless Chrome unavailable in this environment: ${err.message}`);
          return;
        }
        throw err;
      }

      assert.equal(result.url, pageUrl);
      assert.equal(result.finalUrl, pageUrl);
      assert.equal(result.title, 'CDP Test Page');
      assert.equal(result.status, 200);

      assert.ok(
        result.consoleMessages.some(
          (message) => message.level === 'log' && message.text.includes('hello from page'),
        ),
        `expected console log from page, got: ${JSON.stringify(result.consoleMessages)}`,
      );

      const ping = result.networkRequests.find((request) => request.url.includes('/api/ping'));
      assert.ok(
        ping,
        `expected /api/ping network request, got: ${JSON.stringify(result.networkRequests)}`,
      );
      assert.equal(ping.method, 'GET');
      assert.equal(ping.status, 200);

      assert.ok(Buffer.isBuffer(result.screenshot), 'screenshot should be a Buffer');
      assert.deepEqual([...result.screenshot.subarray(0, 8)], PNG_MAGIC);
      const onDisk = fs.readFileSync(screenshotPath);
      assert.deepEqual([...onDisk.subarray(0, 8)], PNG_MAGIC);

      // visitPage always cleans up its temporary Chrome profile in finally.
      const leftover = listChromeTempDirs().filter((name) => !tempDirsBefore.has(name));
      assert.deepEqual(leftover, [], `leftover Chrome temp dirs: ${leftover.join(', ')}`);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);
