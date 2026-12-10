/* =====================================================================
   SecureGate · QR Login — browser side of the protocol
   ---------------------------------------------------------------------
   1. POST /qr/sessions          → server creates a session, returns the QR
                                    and a browser secret (kept in memory only)
   2. GET  /qr/sessions/:id/events (SSE, X-Browser-Token)  → live status
      (falls back to polling /status if streaming is unavailable)
   3. status "approved"          → POST /redeem (X-Browser-Token) — the server
                                    consumes the session ONCE and sets an
                                    HttpOnly + SameSite=Strict cookie
   4. GET  /web/me               → logged-in dashboard
   The browser never decides anything by itself: every state shown here is
   the state reported by the server.
   ===================================================================== */
'use strict';

(() => {
  const API = '/api/v1';
  const $ = (id) => document.getElementById(id);
  const VIEWS = ['idle', 'loading', 'qr', 'redeem', 'result'];

  const dateFmt = new Intl.DateTimeFormat('ar-u-nu-latn', {
    dateStyle: 'medium',
    timeStyle: 'medium',
  });

  /** @type {{id:string, token:string, deadline:number, ttl:number, status:string}|null} */
  let current = null;
  let finished = false;
  let streamAbort = null;
  let pollTimer = null;
  let tickTimer = null;
  let redeeming = false;
  let ttlSeconds = 90;

  // ------------------------------------------------------------------ utils
  function show(view) {
    for (const v of VIEWS) $('view-' + v).dataset.active = String(v === view);
  }

  async function api(path, options = {}) {
    let res;
    try {
      res = await fetch(API + path, { cache: 'no-store', credentials: 'same-origin', ...options });
    } catch (e) {
      const err = new Error('network');
      err.code = 'network';
      throw err;
    }
    let data = null;
    try { data = await res.json(); } catch { /* empty body */ }
    if (!res.ok) {
      const err = new Error(data?.error?.message || 'HTTP ' + res.status);
      err.status = res.status;
      err.code = data?.error?.code || 'http_' + res.status;
      err.retryAfter = data?.error?.retryAfterSeconds;
      throw err;
    }
    return data;
  }

  const fmtTime = (iso) => (iso ? dateFmt.format(new Date(iso)) : '—');
  const pad = (n) => String(n).padStart(2, '0');

  // ------------------------------------------------------- server status chip
  async function checkHealth() {
    const chip = $('conn-chip');
    try {
      const info = await api('/info');
      chip.dataset.state = 'ok';
      const secure = info.https || location.protocol === 'https:';
      $('conn-text').textContent =
        (secure ? 'متصل بالخادم · HTTPS' : 'متصل بالخادم') + (info.publicUrl ? ' · متاح من أي شبكة' : '');
      ttlSeconds = info.qrTtlSeconds || 90;
      $('ttl-label').textContent = String(ttlSeconds);
      // The public (internet) address works for phones on ANY network.
      $('lan-url').textContent = info.publicUrl || info.lanUrls?.[0] || location.origin;
      // The tunnel came up after this QR was made: show a QR that carries the
      // public address, so phones on mobile data can use it too.
      if (info.publicUrl && current && !finished && current.status === 'pending' &&
          current.qrOrigin !== info.publicUrl && $('view-qr').dataset.active === 'true') {
        start();
      }
      if (info.apk?.available && info.apk.qrImage) {
        $('btn-get-app').hidden = false;
        $('apk-qr').src = info.apk.qrImage;
        $('apk-url').textContent = info.apk.downloadUrl;
      }
      return true;
    } catch {
      chip.dataset.state = 'down';
      $('conn-text').textContent = 'الخادم غير متاح';
      return false;
    }
  }

  // ----------------------------------------------------------- session start
  async function start() {
    await stop({ cancel: true });
    finished = false;
    redeeming = false;
    show('loading');
    try {
      const s = await api('/qr/sessions', { method: 'POST' });
      // Correct for clock skew: compute the deadline relative to server time.
      const offset = Date.parse(s.serverTime) - Date.now();
      current = {
        id: s.sessionId,
        token: s.browserToken,
        deadline: Date.parse(s.expiresAt) - offset,
        ttl: s.ttlSeconds,
        status: 'pending',
        qrOrigin: String(s.qrPayload || '').split('|')[1] || null,
      };
      $('qr-img').src = s.qrImage;
      $('session-ref').textContent = s.sessionId.slice(0, 8) + '…';
      resetQrView();
      show('qr');
      tick();
      tickTimer = setInterval(tick, 250);
      openStream(current);
    } catch (e) {
      showError(e);
    }
  }

  function resetQrView() {
    $('qr-stage').classList.remove('dim');
    $('qr-overlay').hidden = true;
    $('qr-pill').classList.remove('scanned');
    $('qr-pill-text').textContent = 'بانتظار المسح…';
    $('waiting-text').textContent = 'افتح التطبيق على هاتفك واضغط «مسح رمز QR».';
    $('timer').classList.remove('warn', 'crit');
  }

  async function stop({ cancel = false } = {}) {
    clearInterval(tickTimer);
    clearInterval(pollTimer);
    tickTimer = pollTimer = null;
    if (streamAbort) streamAbort.abort();
    streamAbort = null;
    const s = current;
    current = null;
    if (cancel && s && !finished && (s.status === 'pending' || s.status === 'scanned')) {
      try {
        await api(`/qr/sessions/${s.id}/cancel`, {
          method: 'POST',
          headers: { 'X-Browser-Token': s.token },
        });
      } catch { /* best effort */ }
    }
  }

  // ------------------------------------------------------------------ timer
  function tick() {
    if (!current) return;
    const remainingMs = current.deadline - Date.now();
    const sec = Math.max(0, Math.ceil(remainingMs / 1000));
    $('timer-value').textContent = `${pad(Math.floor(sec / 60))}:${pad(sec % 60)}`;
    const ratio = Math.max(0, Math.min(1, remainingMs / (current.ttl * 1000)));
    $('progress-bar').style.width = (ratio * 100).toFixed(2) + '%';
    const t = $('timer');
    t.classList.toggle('warn', sec <= 30 && sec > 10);
    t.classList.toggle('crit', sec <= 10);
    // The server is authoritative: when the local timer runs out, ask it.
    if (remainingMs < -1500 && !finished) refreshStatus();
  }

  // -------------------------------------------------------- live updates
  // Some proxies hold back event streams until they end — e.g. Cloudflare
  // quick tunnels, used for access from mobile data, do not support SSE.
  // The server sends the current status as soon as the stream opens, so if
  // nothing arrives within this time the stream is treated as buffered and
  // the page follows the session by polling instead.
  const STREAM_WATCHDOG_MS = 4000;

  async function openStream(sess) {
    const ctrl = new AbortController();
    streamAbort = ctrl;
    let gotData = false;
    let buffered = false;
    const watchdog = setTimeout(() => {
      if (!gotData) {
        buffered = true;
        ctrl.abort();
      }
    }, STREAM_WATCHDOG_MS);
    try {
      const res = await fetch(`${API}/qr/sessions/${sess.id}/events`, {
        headers: { 'X-Browser-Token': sess.token },
        signal: ctrl.signal,
        cache: 'no-store',
      });
      if (!res.ok || !res.body || !window.TextDecoderStream) throw new Error('no-stream');
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!gotData) {
          gotData = true;
          $('transport').textContent = 'تحديث مباشر (SSE)';
        }
        buf += value.replace(/\r/g, '');
        let i;
        while ((i = buf.indexOf('\n\n')) !== -1) {
          const block = buf.slice(0, i);
          buf = buf.slice(i + 2);
          const data = block
            .split('\n')
            .filter((l) => l.startsWith('data:'))
            .map((l) => l.slice(5).trimStart())
            .join('\n');
          if (data && sess === current) handleStatus(JSON.parse(data));
        }
      }
    } catch (e) {
      // Aborted by stop() (new code, page change): nothing more to do.
      if (e.name === 'AbortError' && !buffered) return;
    } finally {
      clearTimeout(watchdog);
    }
    // Stream closed, unavailable or buffered by a proxy: keep following the
    // session by polling.
    if (sess === current && !finished) startPolling();
  }

  function startPolling() {
    $('transport').textContent = 'استطلاع دوري';
    clearInterval(pollTimer);
    pollTimer = setInterval(refreshStatus, 2000);
    refreshStatus();
  }

  async function refreshStatus() {
    const sess = current;
    if (!sess || finished) return;
    try {
      const st = await api(`/qr/sessions/${sess.id}/status`, {
        headers: { 'X-Browser-Token': sess.token },
      });
      if (sess === current) handleStatus(st);
    } catch (e) {
      if (e.code === 'network') {
        $('waiting-text').textContent = 'انقطع الاتصال بالخادم… تتم إعادة المحاولة.';
      }
    }
  }

  // ------------------------------------------------------- state machine
  function handleStatus(st) {
    if (!current || finished) return;
    current.status = st.status;
    switch (st.status) {
      case 'pending':
        break;
      case 'scanned':
        $('qr-stage').classList.add('dim');
        $('qr-overlay').hidden = false;
        $('match-code').textContent = st.matchCode || '--';
        $('match-device').textContent = st.deviceName
          ? `الجهاز: ${st.deviceName} · الحساب: ${st.scannedBy ?? ''}`
          : '';
        $('qr-pill').classList.add('scanned');
        $('qr-pill-text').textContent = 'تم المسح — بانتظار الموافقة';
        $('waiting-text').textContent = `اختر الرقم ${st.matchCode} على هاتفك ثم اضغط «موافقة».`;
        break;
      case 'approved':
        show('redeem');
        redeem();
        break;
      case 'consumed':
        // Only this tab owns the browser secret, so "consumed" means our
        // own redeem succeeded; the redeem() call shows the dashboard.
        break;
      case 'rejected':
        finish();
        showResult(rejectedCopy(st.reason));
        break;
      case 'expired':
        finish();
        showResult(
          st.reason === 'not_redeemed'
            ? { kind: 'warn', title: 'انتهت مهلة التأكيد', text: 'تمت الموافقة لكن لم يُستلم التأكيد في الوقت المحدد، فأُلغيت الجلسة.' }
            : { kind: 'warn', title: 'انتهت صلاحية الرمز', text: `مرت ${ttlSeconds} ثانية دون إتمام المصادقة، ولم يعد هذا الرمز صالحاً للاستخدام.` },
        );
        break;
      case 'cancelled':
        finish();
        showResult({ kind: 'warn', title: 'أُلغي الطلب', text: 'تم إلغاء جلسة تسجيل الدخول هذه.' });
        break;
    }
  }

  function rejectedCopy(reason) {
    switch (reason) {
      case 'match_code_mismatch':
        return { kind: 'bad', title: 'رقم غير مطابق', text: 'اختير على الهاتف رقم يختلف عن الرقم الظاهر هنا، فرفض الخادم الطلب تلقائياً حمايةً للحساب.' };
      case 'reported_not_me':
        return { kind: 'bad', title: 'تم الإبلاغ عن طلب مشبوه', text: 'أفاد صاحب الحساب بأنه لم يطلب تسجيل الدخول هذا. سُجّل حدث أمني لدى الخادم ولم تُنشأ أي جلسة.' };
      default:
        return { kind: 'bad', title: 'تم رفض تسجيل الدخول', text: 'رفض المستخدم الطلب من تطبيق الهاتف، ولم يتم إنشاء أي جلسة لهذا المتصفح.' };
    }
  }

  function finish() {
    finished = true;
    clearInterval(tickTimer);
    clearInterval(pollTimer);
    if (streamAbort) streamAbort.abort();
  }

  // ------------------------------------------------------------- redeem
  async function redeem() {
    if (redeeming || !current) return;
    redeeming = true;
    const sess = current;
    try {
      await api(`/qr/sessions/${sess.id}/redeem`, {
        method: 'POST',
        headers: { 'X-Browser-Token': sess.token },
      });
      finish();
      const me = await api('/web/me');
      showDashboard(me);
    } catch (e) {
      finish();
      if (e.code === 'session_expired') {
        showResult({ kind: 'warn', title: 'انتهت مهلة التأكيد', text: 'انتهت صلاحية الموافقة قبل إتمام تسجيل الدخول.' });
      } else {
        showError(e);
      }
    }
  }

  // ------------------------------------------------------------ results
  const ICONS = {
    ok: 'M5 12.5l4.5 4.5L19 7.5',
    bad: 'M7 7l10 10M17 7L7 17',
    warn: 'M12 7v5l3 2M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z',
  };

  function showResult({ kind, title, text, retryText }) {
    const ico = $('result-ico');
    ico.className = 'result-ico ' + kind;
    ico.replaceChildren(svgPath(ICONS[kind]));
    $('result-title').textContent = title;
    $('result-text').textContent = text;
    $('btn-retry-text').textContent = retryText || 'إنشاء رمز جديد';
    show('result');
  }

  function showError(e) {
    if (e.code === 'rate_limited') {
      showResult({ kind: 'warn', title: 'محاولات كثيرة', text: `${e.message} حاول مجدداً بعد ${e.retryAfter ?? 60} ثانية.`, retryText: 'المحاولة مجدداً' });
    } else if (e.code === 'network') {
      $('conn-chip').dataset.state = 'down';
      $('conn-text').textContent = 'الخادم غير متاح';
      showResult({ kind: 'bad', title: 'تعذر الاتصال بالخادم', text: 'تأكد من تشغيل خادم المصادقة ثم أعد المحاولة.', retryText: 'إعادة المحاولة' });
    } else {
      showResult({ kind: 'bad', title: 'تعذر إكمال العملية', text: e.message || 'حدث خطأ غير متوقع.', retryText: 'المحاولة مجدداً' });
    }
  }

  function svgPath(d) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
    return svg;
  }

  // ---------------------------------------------------------- dashboard
  function showDashboard(me) {
    $('main').classList.add('logged-in');
    $('dashboard').hidden = false;
    $('dash-name').textContent = me.user.displayName;
    $('dash-user').textContent = me.user.username;
    $('dash-device').textContent = me.session.approvedByDevice || '—';
    $('dash-approved').textContent = fmtTime(me.session.approvedAt);
    $('dash-browser').textContent = `${me.session.browser} · ${me.session.os}`;
    $('dash-ip').textContent = me.session.ip || '—';
    $('dash-expires').textContent = fmtTime(me.session.expiresAt);
    document.title = 'تم الدخول · بوابة الدخول الآمن';
  }

  async function logout() {
    try {
      await api('/web/logout', { method: 'POST' });
    } catch { /* already logged out */ }
    $('dashboard').hidden = true;
    $('main').classList.remove('logged-in');
    document.title = 'بوابة الدخول الآمن · QR Login';
    show('idle');
  }

  // --------------------------------------------------------------- wiring
  $('btn-start').addEventListener('click', start);
  $('btn-refresh').addEventListener('click', start);
  $('btn-retry').addEventListener('click', start);
  $('btn-cancel').addEventListener('click', async () => {
    await stop({ cancel: true });
    show('idle');
  });
  $('btn-logout').addEventListener('click', logout);
  $('btn-get-app').addEventListener('click', () => $('app-dialog').showModal());
  $('btn-close-app').addEventListener('click', () => $('app-dialog').close());

  // Closing the page before approval cancels the session on the server, so a
  // late approval from the phone can no longer log anyone in.
  window.addEventListener('pagehide', () => {
    if (current && !finished && (current.status === 'pending' || current.status === 'scanned')) {
      fetch(`${API}/qr/sessions/${current.id}/cancel`, {
        method: 'POST',
        keepalive: true,
        headers: { 'X-Browser-Token': current.token },
      });
    }
  });

  (async function init() {
    await checkHealth();
    setInterval(checkHealth, 15000);
    try {
      const me = await api('/web/me');
      showDashboard(me);
    } catch {
      show('idle');
    }
  })();
})();
