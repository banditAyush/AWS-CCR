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

// Run page: live progress over server-sent events.
const job = document.getElementById('job');
if (job) {
  const log = document.getElementById('log');
  const bar = job.querySelector('.bar');
  const source = new EventSource(job.dataset.events);
  source.onmessage = (e) => {
    log.textContent += JSON.parse(e.data).line + '\n';
    log.scrollTop = log.scrollHeight;
  };
  source.addEventListener('progress', (e) => {
    const p = JSON.parse(e.data);
    document.getElementById('count').textContent = `${p.done} / ${p.total}`;
    document.getElementById('state').textContent = p.status;
    bar.style.width = p.total ? `${Math.round((100 * p.done) / p.total)}%` : '0%';
    if (p.status !== 'running') {
      source.close();
      document.getElementById('next').classList.remove('hidden');
    }
  });
  source.addEventListener('idle', () => source.close());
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
