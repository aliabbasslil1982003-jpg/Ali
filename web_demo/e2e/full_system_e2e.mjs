#!/usr/bin/env node
// =============================================================================
//  Full-system E2E test + screenshot generator
//  REAL backend  +  REAL web page in Chrome (via the DevTools Protocol)
//  +  REAL Flutter app on an Android emulator/device (integration_test).
//
//  Usage (backend already running on :8090, emulator booted):
//    node web_demo/e2e/full_system_e2e.mjs [--server=http://localhost:8090]
//         [--device=emulator-5554] [--skip-app] [--skip-expiry]
//
//  No npm dependencies: Node >= 22 (global fetch + WebSocket).
// =============================================================================
import { spawn, execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdirSync, writeFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const SHOTS = join(ROOT, 'documentation', 'screenshots');
const APP_DIR = join(ROOT, 'flutter_app');

const args = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const [k, v] = a.replace(/^--/, '').split('=');
    return [k, v ?? 'true'];
  }),
);
const SERVER = args.server ?? 'http://localhost:8090';
const DEVICE = args.device ?? 'emulator-5554';
const COORD_PORT = Number(args.port ?? 8095);
const CDP_PORT = 9333;
const ADB = process.env.ANDROID_HOME ? join(process.env.ANDROID_HOME, 'platform-tools', 'adb.exe') : 'adb';
const CHROME =
  args.chrome ??
  [
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  ].find((p) => existsSync(p));

mkdirSync(SHOTS, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...m) => console.log(`[e2e ${new Date().toISOString().slice(11, 19)}]`, ...m);
const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok, detail });
  log(ok ? 'PASS' : 'FAIL', name, detail);
};

// ----------------------------------------------------------------- CDP client
class Cdp {
  static async open(port) {
    const deadline = Date.now() + 20000;
    let targets;
    while (Date.now() < deadline) {
      try {
        targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
        if (targets.some((t) => t.type === 'page')) break;
      } catch { /* not up yet */ }
      await sleep(300);
    }
    const page = targets.find((t) => t.type === 'page');
    const c = new Cdp(page.webSocketDebuggerUrl);
    await c.ready;
    return c;
  }
  constructor(url) {
    this.id = 0;
    this.pending = new Map();
    this.ws = new WebSocket(url);
    this.ready = new Promise((r) => this.ws.addEventListener('open', r, { once: true }));
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve: ok, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? reject(new Error(msg.error.message)) : ok(msg.result);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((ok, reject) => this.pending.set(id, { resolve: ok, reject }));
  }
  // Runs one of the fixed DOM expressions written in this script inside the
  // headless test browser (CDP Runtime.evaluate). No external input is ever
  // evaluated — this is test automation of our own demo page.
  async eval(expr) {
    const r = await this.send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + ' :: ' + expr);
    return r.result.value;
  }
  async waitFor(expr, timeoutMs = 30000, label = expr) {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if (await this.eval(expr)) return true;
      await sleep(150);
    }
    throw new Error('timeout waiting for ' + label);
  }
  async screenshot(file, clip) {
    const r = await this.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false, ...(clip ? { clip } : {}) });
    const buf = Buffer.from(r.data, 'base64');
    if (file) writeFileSync(file, buf);
    return buf;
  }
  async viewport(width, height, mobile = false) {
    await this.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: mobile ? 2 : 1, mobile });
  }
}

const active = (view) => `document.getElementById('view-${view}')?.dataset.active === 'true'`;

// ------------------------------------------------------------ Web page logic
async function startWebSession(page, label) {
  await page.waitFor(`!!document.getElementById('btn-start')`);
  if (await page.eval(active('idle'))) {
    await page.eval(`document.getElementById('btn-start').click()`);
  } else {
    await page.eval(`document.getElementById('btn-retry').click()`);
  }
  await page.waitFor(active('qr'), 15000, 'QR view');
  await page.waitFor(`document.getElementById('qr-img').complete && document.getElementById('qr-img').naturalWidth > 0`);
  await sleep(700); // let the fade-in finish
  if (label) await page.screenshot(join(SHOTS, `${label}.png`));
}

async function captureQrPng(page) {
  // Hide the decorative scan line while photographing the code.
  await page.eval(`document.querySelector('.scanline').style.visibility = 'hidden'`);
  const r = await page.eval(`(() => { const b = document.querySelector('.qr-frame').getBoundingClientRect();
    return { x: b.x, y: b.y, width: b.width, height: b.height }; })()`);
  const png = await page.screenshot(null, { ...r, scale: 2 });
  await page.eval(`document.querySelector('.scanline').style.visibility = ''`);
  return png;
}

async function waitForWebOutcome(page) {
  await page.waitFor(
    `!document.getElementById('dashboard').hidden || ${active('result')}`,
    90000,
    'web outcome',
  );
  await sleep(900);
  if (!(await page.eval(`document.getElementById('dashboard').hidden`))) return 'success';
  const title = await page.eval(`document.getElementById('result-title').textContent`);
  if (title.includes('رفض')) return 'rejected';
  if (title.includes('انتهت')) return 'expired';
  return 'other:' + title;
}

// ------------------------------------------------------------------ helpers
function run(cmd, argv, opts = {}) {
  return new Promise((ok, reject) =>
    execFile(cmd, argv, { encoding: 'buffer', maxBuffer: 64 * 1024 * 1024, ...opts }, (err, stdout, stderr) =>
      err ? reject(new Error(stderr.toString() || err.message)) : ok(stdout)),
  );
}

async function phoneScreenshot(name) {
  const png = await run(ADB, ['-s', DEVICE, 'exec-out', 'screencap', '-p']);
  writeFileSync(join(SHOTS, `${name}.png`), png);
  log('phone screenshot', name, `${(png.length / 1024).toFixed(0)} KB`);
}

// ------------------------------------------------------------------- main
async function main() {
  log('server:', SERVER, '| device:', DEVICE, '| chrome:', CHROME);
  const health = await (await fetch(`${SERVER}/api/v1/health`)).json();
  check('backend reachable', health.status === 'ok');

  const profile = mkdtempSync(join(tmpdir(), 'qr-e2e-chrome-'));
  const chrome = spawn(CHROME, [
    '--headless=new', `--remote-debugging-port=${CDP_PORT}`, `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--hide-scrollbars',
    '--lang=ar', '--window-size=1366,900', 'about:blank',
  ], { stdio: 'ignore' });

  const page = await Cdp.open(CDP_PORT);
  await page.send('Page.enable');
  await page.send('Runtime.enable');
  await page.viewport(1366, 900);
  await page.send('Page.navigate', { url: SERVER + '/' });
  await page.waitFor(`document.readyState === 'complete'`);
  await page.waitFor(`document.getElementById('conn-chip').dataset.state === 'ok'`, 10000, 'server chip');
  await sleep(600);
  await page.screenshot(join(SHOTS, 'web_01_welcome.png'));

  // Shared state for the coordinator API used by the phone.
  const rounds = new Map(); // round -> { qr: Promise<Buffer>, code: Promise<string>, outcome: Promise<string> }
  let queue = Promise.resolve();

  function round(n) {
    if (rounds.has(n)) return rounds.get(n);
    let resolveQr, resolveCode, resolveOutcome;
    const r = {
      qr: new Promise((ok) => (resolveQr = ok)),
      code: new Promise((ok) => (resolveCode = ok)),
      outcome: new Promise((ok) => (resolveOutcome = ok)),
    };
    rounds.set(n, r);
    queue = queue.then(async () => {
      log(`round ${n}: browser starts a QR login`);
      await startWebSession(page, n === 1 ? 'web_02_qr_waiting' : null);
      resolveQr(await captureQrPng(page));
      await page.waitFor(`!document.getElementById('qr-overlay').hidden`, 120000, 'scanned state');
      await sleep(700);
      if (n === 1) await page.screenshot(join(SHOTS, 'web_03_scanned_match_code.png'));
      const code = await page.eval(`document.getElementById('match-code').textContent.trim()`);
      check(`round ${n}: browser switched to "scanned" and shows the match code`, /^\d\d$/.test(code), code);
      resolveCode(code);
      const outcome = await waitForWebOutcome(page);
      if (n === 1) await page.screenshot(join(SHOTS, 'web_04_login_success.png'));
      if (n === 2) await page.screenshot(join(SHOTS, 'web_05_login_rejected.png'));
      resolveOutcome(outcome);
      if (outcome === 'success') {
        // Log out so the next round starts from the login page again.
        await page.eval(`document.getElementById('btn-logout').click()`);
        await page.waitFor(active('idle'), 10000, 'idle after logout');
      }
    }).catch((e) => {
      log('round error', e.message);
      resolveQr(Buffer.alloc(0));
      resolveCode('');
      resolveOutcome('error:' + e.message);
    });
    return r;
  }

  const coordinator = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const n = Number(url.searchParams.get('round') ?? 0);
    try {
      if (url.pathname === '/qr') {
        const png = await round(n).qr;
        res.writeHead(png.length ? 200 : 500, { 'content-type': 'image/png' }).end(png);
      } else if (url.pathname === '/code') {
        res.writeHead(200).end(await round(n).code);
      } else if (url.pathname === '/web') {
        res.writeHead(200).end(await round(n).outcome);
      } else if (url.pathname === '/prepare') {
        // Test-device setup: grant the camera runtime permission up front
        // (like Android's GrantPermissionRule) so the system dialog does not
        // cover the screenshots.
        await run(ADB, ['-s', DEVICE, 'shell', 'pm', 'grant', 'com.hussein.qr_login_app', 'android.permission.CAMERA']);
        log('camera permission granted on', DEVICE);
        res.writeHead(200).end('ok');
      } else if (url.pathname === '/shot') {
        await phoneScreenshot(url.searchParams.get('name'));
        res.writeHead(200).end('ok');
      } else {
        res.writeHead(404).end();
      }
    } catch (e) {
      res.writeHead(500).end(String(e.message));
    }
  });
  await new Promise((ok) => coordinator.listen(COORD_PORT, '127.0.0.1', ok));
  log('coordinator listening on', COORD_PORT, '(emulator: http://10.0.2.2:' + COORD_PORT + ')');

  // ------------------------------------------------- run the Flutter test
  if (args['skip-app'] !== 'true') {
    log('starting the Flutter integration test on', DEVICE, '(first build takes a few minutes)…');
    const code = await new Promise((ok) => {
      const p = spawn('flutter', [
        'test', 'integration_test/full_system_test.dart', '-d', DEVICE,
        '--dart-define=QR_SERVER_URL=http://10.0.2.2:8090',
        `--dart-define=E2E_COORDINATOR=http://10.0.2.2:${COORD_PORT}`,
      ], { cwd: APP_DIR, shell: true, stdio: ['ignore', 'pipe', 'pipe'] });
      const echo = (d) => d.toString().split(/\r?\n/).filter(Boolean).forEach((l) => console.log('   [flutter]', l));
      p.stdout.on('data', echo);
      p.stderr.on('data', echo);
      p.on('close', ok);
    });
    check('Flutter app integration test on the device', code === 0, `exit ${code}`);
    for (const [n, expected] of [[1, 'success'], [2, 'rejected']]) {
      if (rounds.has(n)) check(`round ${n}: web page final state = ${expected}`, (await rounds.get(n).outcome) === expected);
    }
  }

  // ------------------------------------------- expiry on the web page
  if (args['skip-expiry'] !== 'true') {
    const info = await (await fetch(`${SERVER}/api/v1/info`)).json();
    log(`expiry scenario: waiting ${info.qrTtlSeconds}s for an unscanned QR to expire…`);
    await startWebSession(page, null);
    await sleep((info.qrTtlSeconds - 25) * 1000);
    await page.screenshot(join(SHOTS, 'web_06_timer_warning.png'));
    const outcome = await waitForWebOutcome(page);
    await page.screenshot(join(SHOTS, 'web_07_qr_expired.png'));
    check('unscanned QR expires on the web page', outcome === 'expired', outcome);
  }

  // ------------------------------------------- security monitor page
  if (args['admin-key']) {
    await page.viewport(1366, 1500); // tall enough to show the event table
    await page.send('Page.navigate', { url: SERVER + '/monitor.html' });
    await page.waitFor(`document.readyState === 'complete'`);
    await page.eval(`(() => { const i = document.getElementById('key-input');
      i.value = ${JSON.stringify(args['admin-key'])};
      document.getElementById('key-form').requestSubmit(); })()`);
    await page.waitFor(`!document.getElementById('events-card').hidden`, 10000, 'monitor events');
    await sleep(1200);
    await page.screenshot(join(SHOTS, 'web_10_security_monitor.png'));
    const rows = await page.eval(`document.querySelectorAll('#events tr').length`);
    check('security monitor lists audit events', rows > 0, `${rows} rows`);
  }

  // --------------------------------------------- responsive (phone) view
  await page.viewport(390, 844, true);
  await page.send('Page.navigate', { url: SERVER + '/' });
  await page.waitFor(`document.readyState === 'complete'`);
  await sleep(800);
  await page.screenshot(join(SHOTS, 'web_08_mobile_welcome.png'));
  await startWebSession(page, 'web_09_mobile_qr');
  await page.eval(`document.getElementById('btn-cancel').click()`);

  coordinator.close();
  page.ws.close();
  chrome.kill();
  await sleep(500);
  try { rmSync(profile, { recursive: true, force: true }); } catch { /* chrome may still hold files */ }

  const failed = results.filter((r) => !r.ok);
  console.log('\n================ E2E SUMMARY ================');
  for (const r of results) console.log(`${r.ok ? '✔' : '✘'} ${r.name}${r.detail ? '  (' + r.detail + ')' : ''}`);
  console.log(`=============================================\n${results.length - failed.length}/${results.length} checks passed`);
  const resultsFile = args['results-file'] ?? 'e2e_results.json';
  writeFileSync(join(SHOTS, resultsFile), JSON.stringify({ date: new Date().toISOString(), results }, null, 2));
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
