'use strict';

(() => {
  const $ = (id) => document.getElementById(id);
  const LABELS = {
    pending: 'بانتظار المسح', scanned: 'تم المسح', approved: 'موافَق عليها',
    consumed: 'مكتملة', rejected: 'مرفوضة', expired: 'منتهية', cancelled: 'ملغاة',
  };
  const SEV = { info: 'معلومة', warning: 'تحذير', critical: 'حرِج' };
  const fmt = new Intl.DateTimeFormat('ar-u-nu-latn', { timeStyle: 'medium' });
  let key = null;
  let timer = null;

  try { key = sessionStorage.getItem('qr-admin-key'); } catch { /* storage blocked */ }

  async function get(path) {
    const res = await fetch('/api/v1/admin/' + path, { headers: { 'X-Admin-Key': key }, cache: 'no-store' });
    if (!res.ok) throw new Error(String(res.status));
    return res.json();
  }

  function cell(text, cls) {
    const td = document.createElement('td');
    if (cls) td.className = cls;
    td.textContent = text ?? '—';
    return td;
  }

  async function refresh() {
    try {
      const [stats, audit] = await Promise.all([get('stats'), get('audit?limit=60')]);
      $('mon-chip').dataset.state = 'ok';
      $('mon-text').textContent = 'تحديث كل ثانيتين';
      $('stats-card').hidden = $('events-card').hidden = false;

      const boxes = [];
      for (const [k, label] of Object.entries(LABELS)) {
        const d = document.createElement('div');
        d.className = 'stat';
        const b = document.createElement('b');
        b.textContent = stats.sessionsByStatus[k] ?? 0;
        const s = document.createElement('span');
        s.textContent = label;
        d.append(b, s);
        boxes.push(d);
      }
      for (const [k, v] of Object.entries(stats.auditBySeverity)) {
        const d = document.createElement('div');
        d.className = 'stat';
        const b = document.createElement('b');
        b.textContent = v;
        const s = document.createElement('span');
        s.textContent = 'أحداث: ' + (SEV[k] || k);
        d.append(b, s);
        boxes.push(d);
      }
      $('stats').replaceChildren(...boxes);

      const rows = audit.items.map((e) => {
        const tr = document.createElement('tr');
        const sev = document.createElement('td');
        const tag = document.createElement('span');
        tag.className = 'sev ' + e.severity;
        tag.textContent = SEV[e.severity] || e.severity;
        sev.appendChild(tag);
        tr.append(
          cell(e.id),
          cell(fmt.format(new Date(e.time))),
          sev,
          cell(e.event),
          cell(e.sessionId),
          cell(e.ip),
          cell(e.details ? JSON.stringify(e.details) : '', 'details'),
        );
        return tr;
      });
      $('events').replaceChildren(...rows);
    } catch (e) {
      $('mon-chip').dataset.state = 'down';
      $('mon-text').textContent = e.message === '401' ? 'مفتاح غير صحيح' : 'تعذر الاتصال';
    }
  }

  function startLoop() {
    clearInterval(timer);
    refresh();
    timer = setInterval(refresh, 2000);
  }

  $('key-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    key = $('key-input').value.trim();
    try { sessionStorage.setItem('qr-admin-key', key); } catch { /* ignore */ }
    startLoop();
  });

  if (key) startLoop();
})();
