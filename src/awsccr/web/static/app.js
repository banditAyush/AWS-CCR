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

// Live progress over server-sent events (scan on the Run page, model runs on AI review).
document.querySelectorAll('[data-events]').forEach((job) => {
  const log = job.querySelector('.log');
  const bar = job.querySelector('.bar');
  const source = new EventSource(job.dataset.events);
  source.onmessage = (e) => {
    log.textContent += JSON.parse(e.data).line + '\n';
    log.scrollTop = log.scrollHeight;
  };
  source.addEventListener('progress', (e) => {
    const p = JSON.parse(e.data);
    job.querySelector('.count').textContent = `${p.done} / ${p.total}`;
    job.querySelector('.state').textContent = p.status;
    bar.style.width = p.total ? `${Math.round((100 * p.done) / p.total)}%` : '0%';
    if (p.status !== 'running') {
      source.close();
      job.querySelector('.next').classList.remove('hidden');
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
    } catch (e) {
      btn.textContent = 'Copy failed';
    }
    setTimeout(() => { btn.textContent = label; }, 1400);
  });
});

// Buttons that need an explicit yes.
document.querySelectorAll('[data-confirm]').forEach((btn) => {
  btn.addEventListener('click', (e) => {
    if (!window.confirm(btn.dataset.confirm)) e.preventDefault();
  });
});

// Theme toggle (dark by default); remembered per browser when storage is available.
const toggle = document.getElementById('theme-toggle');
if (toggle) {
  toggle.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('ccr-theme', next); } catch (e) { /* storage unavailable */ }
  });
}
