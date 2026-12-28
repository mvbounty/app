import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const CHROME_CANDIDATES = [
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
];

const DEVTOOLS_RE = /DevTools listening on (ws:\/\/[^\s]+)/;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Race a promise against a timer, always clearing the timer when the promise wins. */
function raceWithTimeout(promise, ms, timeoutValue) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve(timeoutValue);
    }, Math.max(0, ms));
    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

function tail(text, max = 800) {
  const value = String(text || '');
  return value.length > max ? value.slice(-max) : value;
}

export function findChrome() {
  const fromEnv = process.env.CHROME_PATH;
  if (fromEnv && fs.existsSync(fromEnv)) return fromEnv;
  for (const candidate of CHROME_CANDIDATES) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export function isChromeAvailable() {
  return Boolean(findChrome());
}

function signalProcessTree(proc, signal) {
  if (!proc.pid) return;
  try {
    if (process.platform !== 'win32') {
      // Chrome is spawned as its own process group leader, so signal helpers too.
      process.kill(-proc.pid, signal);
      return;
    }
  } catch {
    // fall through to signaling the main process
  }
  try {
    proc.kill(signal);
  } catch {
    // process already gone
  }
}

async function killAndWait(proc, exitPromise, { graceMs = 1500 } = {}) {
  if (!proc.pid || proc.exitCode !== null || proc.signalCode !== null) return;
  signalProcessTree(proc, 'SIGTERM');
  const timedOut = await raceWithTimeout(exitPromise.then(() => false), graceMs, true);
  if (timedOut) {
    signalProcessTree(proc, 'SIGKILL');
    await raceWithTimeout(exitPromise, 1000, null);
  }
  // Give Chrome helper processes a moment to finish shutting down before the
  // profile directory is removed, otherwise they may recreate it.
  await sleep(50);
}

export async function launchChrome({ headless = true, port = 0, timeoutMs = 15000, extraArgs = [] } = {}) {
  const chromePath = findChrome();
  if (!chromePath) {
    throw new Error(
      'Chrome/Chromium not found. Set CHROME_PATH or install google-chrome/chromium.',
    );
  }

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-chrome-'));
  const args = [
    ...(headless ? ['--headless=new'] : []),
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${userDataDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    ...extraArgs,
    'about:blank',
  ];

  const proc = spawn(chromePath, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: process.platform !== 'win32',
  });
  let stderr = '';
  let stdout = '';
  let closed = false;

  const exitPromise = new Promise((resolve) => {
    proc.once('exit', (code, signal) => resolve({ code, signal }));
  });

  const removeUserDataDir = async () => {
    for (let attempt = 0; attempt < 10; attempt += 1) {
      try {
        fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
      } catch {
        // retry below
      }
      if (!fs.existsSync(userDataDir)) return;
      await sleep(100);
    }
  };

  let wsUrl;
  try {
    wsUrl = await new Promise((resolve, reject) => {
      let settled = false;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn(value);
      };
      const timer = setTimeout(() => {
        finish(
          reject,
          new Error(
            `Chrome did not expose a DevTools endpoint within ${timeoutMs}ms. stderr: ${tail(stderr) || '(empty)'}`,
          ),
        );
      }, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();

      proc.on('error', (err) => {
        finish(reject, new Error(`Failed to spawn Chrome (${chromePath}): ${err.message}`));
      });
      proc.stdout.on('data', (chunk) => {
        stdout += chunk.toString();
      });
      proc.stderr.on('data', (chunk) => {
        stderr += chunk.toString();
        if (settled) return;
        const match = stderr.match(DEVTOOLS_RE);
        if (match) finish(resolve, match[1]);
      });
      proc.once('exit', (code, signal) => {
        finish(
          reject,
          new Error(
            `Chrome exited before DevTools was ready (code=${code}, signal=${signal}). stderr: ${tail(stderr) || '(empty)'}`,
          ),
        );
      });
      // In case the endpoint line arrived before listeners were attached.
      const buffered = stderr.match(DEVTOOLS_RE);
      if (buffered) finish(resolve, buffered[1]);
    });
  } catch (err) {
    await killAndWait(proc, exitPromise);
    await removeUserDataDir();
    throw err;
  }

  let actualPort = Number(port) || 0;
  try {
    actualPort = Number(new URL(wsUrl).port) || actualPort;
  } catch {
    // keep provided port
  }

  const close = async () => {
    if (closed) return;
    closed = true;
    await killAndWait(proc, exitPromise);
    await removeUserDataDir();
  };

  return {
    wsUrl,
    port: actualPort,
    proc,
    userDataDir,
    close,
  };
}

export class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.closed = false;
  }

  async connect() {
    if (typeof WebSocket === 'undefined') {
      throw new Error(
        'Global WebSocket is not available; Node.js >= 22 (or 24) is required for CDP automation.',
      );
    }
    await new Promise((resolve, reject) => {
      let opened = false;
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;

      ws.addEventListener('open', () => {
        opened = true;
        resolve();
      });

      ws.addEventListener('error', (event) => {
        const message = event?.message || event?.error?.message || 'WebSocket error';
        if (!opened) {
          reject(new Error(`Failed to connect to Chrome DevTools at ${this.wsUrl}: ${message}`));
        }
      });

      ws.addEventListener('close', () => {
        this.closed = true;
        this._rejectPending(new Error('CDP connection closed'));
      });

      ws.addEventListener('message', (event) => {
        this._handleMessage(event.data);
      });
    });
    return this;
  }

  _rejectPending(error) {
    if (this.pending.size === 0) return;
    const entries = [...this.pending.values()];
    this.pending.clear();
    for (const entry of entries) entry.reject(error);
  }

  _handleMessage(data) {
    let message;
    try {
      const text = typeof data === 'string' ? data : Buffer.from(data).toString('utf8');
      message = JSON.parse(text);
    } catch {
      return;
    }

    if (message.id !== undefined) {
      const entry = this.pending.get(message.id);
      if (!entry) return;
      this.pending.delete(message.id);
      if (message.error) {
        const error = new Error(
          `CDP ${entry.method} failed: ${message.error.message || JSON.stringify(message.error)}`,
        );
        error.code = message.error.code;
        error.data = message.error.data;
        entry.reject(error);
      } else {
        entry.resolve(message.result);
      }
      return;
    }

    if (message.method) {
      const handlers = this.listeners.get(message.method);
      if (!handlers) return;
      for (const handler of [...handlers]) {
        try {
          handler(message.params || {}, message);
        } catch {
          // listener errors must not break the CDP loop
        }
      }
    }
  }

  send(method, params = {}, sessionId, timeoutMs = 0) {
    if (!this.ws || this.closed) {
      return Promise.reject(new Error('CDP connection is not open'));
    }
    const id = this.nextId++;
    const message = { id, method, params };
    if (sessionId) message.sessionId = sessionId;

    return new Promise((resolve, reject) => {
      let timer = null;
      const settle = (fn) => (value) => {
        if (timer) clearTimeout(timer);
        fn(value);
      };
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          this.pending.delete(id);
          reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      }
      this.pending.set(id, { method, resolve: settle(resolve), reject: settle(reject) });
      try {
        this.ws.send(JSON.stringify(message));
      } catch (err) {
        this.pending.delete(id);
        if (timer) clearTimeout(timer);
        reject(err);
      }
    });
  }

  on(method, handler) {
    let handlers = this.listeners.get(method);
    if (!handlers) {
      handlers = new Set();
      this.listeners.set(method, handlers);
    }
    handlers.add(handler);
    return () => handlers.delete(handler);
  }

  once(method, timeoutMs = 0) {
    return new Promise((resolve, reject) => {
      let timer = null;
      const off = this.on(method, (params, message) => {
        if (timer) clearTimeout(timer);
        off();
        resolve({ params, message });
      });
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          off();
          reject(new Error(`Timed out waiting for CDP event ${method} after ${timeoutMs}ms`));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      }
    });
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    try {
      this.ws?.close();
    } catch {
      // ignore close errors
    }
    this._rejectPending(new Error('CDP connection closed'));
  }
}

function formatRemoteObject(arg) {
  if (arg === undefined || arg === null) return String(arg);
  if (typeof arg !== 'object') return String(arg);
  if (arg.type === 'string') return arg.value ?? '';
  if ('value' in arg) {
    return typeof arg.value === 'object' ? JSON.stringify(arg.value) : String(arg.value);
  }
  return arg.description ?? arg.unserializableValue ?? arg.type ?? '';
}

/** Resolve a screenshot destination to an absolute path, or null when unset/empty. */
export function resolveScreenshotPath(screenshotPath) {
  if (typeof screenshotPath !== 'string' || !screenshotPath.trim()) return null;
  return path.resolve(screenshotPath);
}

export async function visitPage(
  url,
  { timeoutMs = 20000, screenshotPath, captureNetwork = true, captureConsole = true } = {},
) {
  const deadline = Date.now() + timeoutMs;
  const remaining = () => Math.max(0, deadline - Date.now());

  const chrome = await launchChrome({
    timeoutMs: Math.max(1000, Math.min(15000, remaining())),
  });
  let cdp = null;

  try {
    cdp = new CdpClient(chrome.wsUrl);
    await cdp.connect();

    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' }, undefined, 5000);
    const { sessionId } = await cdp.send(
      'Target.attachToTarget',
      { targetId, flatten: true },
      undefined,
      5000,
    );

    await cdp.send('Page.enable', {}, sessionId, 5000);
    await cdp.send('Runtime.enable', {}, sessionId, 5000);
    if (captureConsole) await cdp.send('Log.enable', {}, sessionId, 5000);
    if (captureNetwork) await cdp.send('Network.enable', {}, sessionId, 5000);

    const consoleMessages = [];
    const networkRequests = [];
    const requestsById = new Map();
    let mainRequestId = null;
    let mainStatus = null;
    let resolveLoad;
    const loadFired = new Promise((resolve) => {
      resolveLoad = resolve;
    });

    cdp.on('Page.loadEventFired', (_params, message) => {
      if (message.sessionId === sessionId) resolveLoad();
    });

    if (captureConsole) {
      cdp.on('Runtime.consoleAPICalled', (params, message) => {
        if (message.sessionId !== sessionId) return;
        const text = (params.args || []).map(formatRemoteObject).join(' ');
        consoleMessages.push({ level: params.type || 'log', text });
      });
      cdp.on('Log.entryAdded', (params, message) => {
        if (message.sessionId !== sessionId) return;
        const entry = params.entry || {};
        consoleMessages.push({ level: entry.level || 'info', text: entry.text || '' });
      });
    }

    if (captureNetwork) {
      cdp.on('Network.requestWillBeSent', (params, message) => {
        if (message.sessionId !== sessionId) return;
        const request = params.request || {};
        const record = {
          url: request.url || '',
          method: request.method || 'GET',
          resourceType: params.type || 'Other',
          status: null,
        };
        if (request.postData !== undefined) record.postData = request.postData;
        networkRequests.push(record);
        requestsById.set(params.requestId, record);
        if (params.type === 'Document' && mainRequestId === null) {
          mainRequestId = params.requestId;
        }
      });
      cdp.on('Network.responseReceived', (params, message) => {
        if (message.sessionId !== sessionId) return;
        const response = params.response || {};
        const record = requestsById.get(params.requestId);
        if (record) {
          record.status = response.status ?? record.status;
        } else {
          networkRequests.push({
            url: response.url || '',
            method: 'GET',
            resourceType: params.type || 'Other',
            status: response.status ?? null,
          });
        }
        if (params.requestId === mainRequestId) mainStatus = response.status ?? mainStatus;
      });
    }

    const navigation = await cdp.send(
      'Page.navigate',
      { url },
      sessionId,
      Math.max(1000, remaining()),
    );
    if (navigation?.errorText) {
      throw new Error(`Failed to navigate to ${url}: ${navigation.errorText}`);
    }

    const loadTimedOut = await raceWithTimeout(loadFired.then(() => false), remaining(), true);

    // Let late console/network events (e.g. fetch() started by inline scripts) arrive.
    await sleep(loadTimedOut ? 100 : 150);

    let finalUrl = url;
    let title = '';
    try {
      const result = await cdp.send(
        'Runtime.evaluate',
        { expression: 'location.href', returnByValue: true },
        sessionId,
        3000,
      );
      if (typeof result?.result?.value === 'string') finalUrl = result.result.value;
    } catch {
      // keep requested URL
    }
    try {
      const result = await cdp.send(
        'Runtime.evaluate',
        { expression: 'document.title', returnByValue: true },
        sessionId,
        3000,
      );
      if (typeof result?.result?.value === 'string') title = result.result.value;
    } catch {
      // keep empty title
    }
    if (mainStatus === null && captureNetwork) {
      try {
        const result = await cdp.send(
          'Runtime.evaluate',
          {
            expression:
              "(() => { try { const e = performance.getEntriesByType('navigation')[0]; return e && e.responseStatus ? e.responseStatus : null; } catch { return null; } })()",
            returnByValue: true,
          },
          sessionId,
          3000,
        );
        if (typeof result?.result?.value === 'number') mainStatus = result.result.value;
      } catch {
        // status stays null
      }
    }

    let screenshot = null;
    try {
      const shot = await cdp.send('Page.captureScreenshot', { format: 'png' }, sessionId, 5000);
      if (shot?.data) screenshot = Buffer.from(shot.data, 'base64');
    } catch {
      screenshot = null;
    }
    if (screenshot) {
      const resolvedScreenshotPath = resolveScreenshotPath(screenshotPath);
      if (resolvedScreenshotPath) {
        fs.mkdirSync(path.dirname(resolvedScreenshotPath), { recursive: true });
        fs.writeFileSync(resolvedScreenshotPath, screenshot);
      }
    }

    return {
      url,
      finalUrl,
      title,
      status: mainStatus,
      consoleMessages,
      networkRequests,
      screenshot,
    };
  } finally {
    if (cdp) cdp.close();
    await chrome.close();
  }
}
