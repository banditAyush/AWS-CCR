// Access page: show only the fields for the chosen method.
function syncMethod() {
  const picked = document.querySelector('input[name=method]:checked');
  if (!picked) return;
  document.querySelectorAll('[data-for]').forEach((el) => {
    el.classList.toggle('hidden', !el.dataset.for.split(' ').includes(picked.value));
  });
}
document.querySelectorAll('input[name=method]').forEach((r) => r.addEventListener('change', syncMethod));
syncMethod();

// Scope page: "all" toggles.
document.querySelectorAll('[data-check-all]').forEach((box) => {
  box.addEventListener('change', () => {
    document.querySelectorAll('#' + box.dataset.checkAll + ' input[type=checkbox]')
      .forEach((c) => { c.checked = box.checked; });
  });
});
document.querySelectorAll('[data-toggle-all]').forEach((box) => {
  const group = document.getElementById(box.dataset.toggleAll);
  const sync = () => group.querySelectorAll('input').forEach((c) => { c.disabled = box.checked; });
  box.addEventListener('change', sync);
  sync();
});

// Unsaved typing or a changed choice in any form on this page.
let formEdited = false;
document.addEventListener('input', (e) => { if (e.target.closest('form')) formEdited = true; });

// Live progress over server-sent events (scan on the Run page, model runs on AI review).
document.querySelectorAll('[data-events]').forEach((job) => {
  const log = job.querySelector('.log');
  const bar = job.querySelector('.bar');
  const source = new EventSource(job.dataset.events);
  // What this page was rendered with. A job that was already over at load time never reloads.
  const watchedRunning = job.dataset.state === 'running';
  source.onmessage = (e) => {
    log.textContent += JSON.parse(e.data).line + '\n';
    log.scrollTop = log.scrollHeight;
  };
  source.addEventListener('progress', (e) => {
    const p = JSON.parse(e.data);
    job.querySelector('.count').textContent = p.total ? `${p.done} of ${p.total}` : `${p.done} written`;
    job.querySelector('.state').textContent = p.status;
    job.dataset.state = p.status;
    job.dataset.total = p.total;
    const pct = p.total ? Math.round((100 * p.done) / p.total) : 0;
    bar.style.width = `${pct}%`;
    const pctLabel = job.querySelector('.pct');
    if (pctLabel) pctLabel.textContent = p.total ? `${pct}%` : '';
    if (p.status !== 'running') {
      source.close();
      if ('refreshOnFinish' in job.dataset) {
        // The rest of the page was rendered before the job's output existed: load it fresh,
        // unless that would throw away something being typed (then offer the refresh link).
        // A page rendered after the job ended is already fresh and needs neither.
        if (watchedRunning && !formEdited) location.reload();
        else if (watchedRunning) job.querySelector('.next').classList.remove('hidden');
      } else {
        job.querySelector('.next').classList.remove('hidden');
      }
    }
  });
  source.addEventListener('idle', () => source.close());
});

// Copy buttons: data-copy holds the text, data-copy-from names an element to copy.
document.querySelectorAll('[data-copy], [data-copy-from]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const text = btn.dataset.copyFrom
      ? document.getElementById(btn.dataset.copyFrom).textContent
      : btn.dataset.copy;
    const label = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'Copied';
      btn.classList.add('copied');
    } catch (e) {
      btn.textContent = 'Copy failed';
    }
    setTimeout(() => { btn.textContent = label; btn.classList.remove('copied'); }, 1400);
  });
});

// Buttons that need an explicit yes. A styled dialog with the same contract as window.confirm:
// nothing is submitted unless the user says yes, and the submit keeps the button's name and value.
function askConfirm(message, onYes) {
  const dlg = document.createElement('dialog');
  dlg.className = 'confirm';
  dlg.setAttribute('aria-labelledby', 'confirm-title');
  const title = document.createElement('h2');
  title.id = 'confirm-title';
  title.textContent = 'Please confirm';
  const text = document.createElement('p');
  text.textContent = message;
  const acts = document.createElement('div');
  acts.className = 'acts';
  const no = document.createElement('button');
  no.type = 'button';
  no.className = 'secondary';
  no.textContent = 'Cancel';
  const yes = document.createElement('button');
  yes.type = 'button';
  yes.textContent = 'Continue';
  acts.append(no, yes);
  dlg.append(title, text, acts);
  no.addEventListener('click', () => dlg.close());
  yes.addEventListener('click', () => { dlg.close(); onYes(); });
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  no.focus();
}
document.querySelectorAll('[data-confirm]').forEach((btn) => {
  btn.addEventListener('click', (e) => {
    e.preventDefault();
    askConfirm(btn.dataset.confirm, () => {
      if (btn.form) btn.form.requestSubmit(btn);
    });
  });
});

// Scope page: say what the scan will cover, next to the button that starts it.
const picked = document.getElementById('scope-picked');
if (picked) {
  const update = () => {
    const all = document.querySelector('[name=all_regions]');
    const regions = document.querySelectorAll('#regions input');
    const r = all && all.checked ? regions.length : document.querySelectorAll('#regions input:checked').length;
    const s = document.querySelectorAll('#services input:checked').length;
    const rText = r === 0 ? 'global services only' : `${r} region${r === 1 ? '' : 's'}`;
    picked.textContent = `${s} service${s === 1 ? '' : 's'}, ${rText}`;
  };
  document.addEventListener('change', update);
  update();
}

// Results page: the control map's tooltip, and its one entrance per scan per session.
const map = document.getElementById('control-map');
if (map) {
  const tip = document.createElement('div');
  tip.className = 'tip hidden';
  tip.setAttribute('role', 'tooltip');
  document.body.append(tip);
  map.addEventListener('mouseover', (e) => {
    const cell = e.target.closest('.cell');
    if (!cell) { tip.classList.add('hidden'); return; }
    const id = document.createElement('b');
    id.textContent = cell.dataset.tipId;
    const status = document.createTextNode(cell.dataset.tipStatus);
    const title = document.createElement('span');
    title.textContent = cell.dataset.tip;
    tip.replaceChildren(id, status, title);
    tip.classList.remove('hidden');
    const box = cell.getBoundingClientRect();
    const w = tip.offsetWidth;
    tip.style.left = `${Math.max(8, Math.min(box.left + box.width / 2 - w / 2, innerWidth - w - 8))}px`;
    const above = box.top - tip.offsetHeight - 8;
    tip.style.top = `${above > 8 ? above : box.bottom + 8}px`;
  });
  map.addEventListener('mouseleave', () => tip.classList.add('hidden'));
  try {
    const key = `ccr-map-${location.pathname}`;
    if (!sessionStorage.getItem(key)) {
      sessionStorage.setItem(key, '1');
      map.classList.add('reveal');
    }
  } catch (e) { /* storage unavailable: no entrance */ }
}

// A link to something inside a closed <details> (a section or a problem list) opens it.
function openTarget() {
  if (!location.hash) return;
  const target = document.getElementById(location.hash.slice(1));
  const box = target && target.closest('details');
  if (box) { box.open = true; target.scrollIntoView(); }
}
addEventListener('hashchange', openTarget);
openTarget();

// AI review: highlight the section you are in.
const index = document.querySelector('.svc-tabs.index');
if (index && 'IntersectionObserver' in window) {
  const links = new Map([...index.querySelectorAll('a[href^="#"]')].map((a) => [a.getAttribute('href').slice(1), a]));
  const seen = new IntersectionObserver((entries) => {
    entries.forEach((en) => {
      if (!en.isIntersecting) return;
      links.forEach((a) => a.classList.remove('here'));
      const link = links.get(en.target.id);
      if (link) link.classList.add('here');
    });
  }, { rootMargin: '-15% 0px -75% 0px' });
  links.forEach((_, id) => { const el = document.getElementById(id); if (el) seen.observe(el); });
}

// Theme toggle (dark by default); remembered per browser when storage is available.
const toggle = document.getElementById('theme-toggle');
if (toggle) {
  toggle.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('ccr-theme', next); } catch (e) { /* storage unavailable */ }
  });
}
