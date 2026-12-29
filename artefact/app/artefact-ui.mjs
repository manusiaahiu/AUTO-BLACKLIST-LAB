import { types, normalize } from '/rules.mjs';

const $ = name => document.querySelector(name);
const dialog = $('#dialog');
const config = await fetch('/api/config').then(result => result.json());
const key = 'artefact-publisher-room';
const room = localStorage.getItem(key) || Array.from(crypto.getRandomValues(new Uint8Array(16)), value =>
  value.toString(16).padStart(2, '0')).join('');
localStorage.setItem(key, room);
const labels = { ip: 'IP', domain: 'DNS', hash: '#' };
let tab = 'ip';
let feeds = null;
let error = '';
let toastTimer;

function esc(value) {
  return String(value).replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
}

function url(path, advertise = false) {
  const result = new URL(path, (advertise && config.origin) || location.origin);
  if (config.hosted) result.searchParams.set('lab', room);
  return result.href;
}

function button(label, action, id = '', kind = 'secondary') {
  return `<button type="button" class="${kind}" data-act="${action}" data-id="${esc(id)}">${esc(label)}</button>`;
}

function showToast(message) {
  $('#toast').textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('#toast').textContent = ''; }, 3500);
}

async function load() {
  try {
    const response = await fetch(url('/api/artefact'), { cache: 'no-store' });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    feeds = await response.json();
    error = '';
  } catch (problem) {
    error = 'Feed gagal dimuat. ' + problem.message;
  }
}

async function write(next) {
  const response = await fetch(url('/api/artefact'), {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(next)
  });
  if (!response.ok) throw new Error(await response.text());
  feeds = await response.json();
}

function render() {
  const keys = Object.keys(types);
  const cards = keys.map(type => `<article class="card">
    <div class="card-head"><div class="card-identity"><span class="icon ${type}">${labels[type]}</span><div><h3>${types[type].title}</h3>
      <div class="tagline">${types[type].path}</div></div></div><span class="badge neutral">${feeds ? feeds[type].length + ' entri' : 'Memuat'}</span></div>
    <div class="endpoint mono">${esc(url(types[type].path, true))}</div>
    <div class="actions">${button('Salin URL', 'copy', type, 'secondary mini')}<a class="secondary mini" href="${esc(url(types[type].path))}" target="_blank" rel="noopener">Buka TXT</a></div></article>`).join('');
  const entries = feeds?.[tab] ?? [];
  const rows = entries.map((entry, index) =>
    `<tr><td class="mono">${esc(entry)}</td><td>${button('Hapus', 'delete', index, 'secondary mini')}</td></tr>`).join('');
  $('#main').innerHTML = `<div class="page-head"><div><h1>Threat Feeds</h1>
    <p>Publikasikan IP, domain, dan hash sebagai file TXT. Salin URL tiap feed untuk dipakai sebagai URI pada satu External Connector.</p></div>
    ${button('Tambah indikator', 'add', tab, 'primary')}</div>
    ${error ? `<p class="callout" role="alert">${esc(error)}</p>` : ''}
    <div class="grid three">${cards}</div>
    <section class="block"><div class="section-head"><h2>Isi feed</h2>
    <div class="tabs" role="group" aria-label="Tipe feed">${keys.map(type =>
      `<button type="button" class="tab" aria-pressed="${type === tab}" data-act="tab" data-id="${type}">${types[type].title}</button>`
    ).join('')}</div></div>
    ${rows ? `<div class="table-wrap"><table><thead><tr><th scope="col">Indikator</th><th scope="col">Aksi</th></tr></thead>
      <tbody>${rows}</tbody></table></div>` : '<div class="panel empty">Belum ada entri untuk feed ini.</div>'}</section>
    <div class="block callout">URL lengkap pada feed Domain Name disimpan sebagai hostname. Firewall Simulator menarik pembaruan saat refresh sesuai pengaturan connector.</div>`;
}

function open(title, body) {
  dialog.innerHTML = `<div class="dialog-head"><h2 id="dialog-title">${esc(title)}</h2>${button('Tutup','close','','secondary mini')}</div>
    <div class="dialog-body">${body}</div>`;
  if (!dialog.open) dialog.showModal();
}

function form(fields, action, label, type = '', entry = '') {
  return `<form data-action="${action}" data-type="${esc(type)}" data-entry="${esc(entry)}">${fields}
    <p class="form-error" data-error role="alert"></p><div class="form-actions">${button('Batal', 'close')}
    <button class="primary" type="submit">${label}</button></div></form>`;
}

const actions = {
  menu() {
    const open = $('#side').classList.toggle('open');
    $('.menu').setAttribute('aria-expanded', String(open));
  },
  close() { dialog.close(); },
  tab(type) { tab = type; render(); },
  add(type) {
    const options = Object.keys(types).map(item =>
      `<option value="${item}" ${item === type ? 'selected' : ''}>${types[item].title}</option>`).join('');
    open('Tambah indikator', form(`<label>Tipe indikator<select name="type">${options}</select></label>
      <label>Indikator<input name="value" required maxlength="253" autofocus></label>
      <p class="note">IPv4, CIDR, rentang IPv4 · Domain atau URL · MD5, SHA-1, atau SHA-256</p>`, 'add', 'Simpan'));
  },
  delete(id) {
    const entry = feeds?.[tab][Number(id)];
    if (!entry) return;
    open('Hapus indikator', form(`<p>Hapus <code>${esc(entry)}</code> dari feed ${types[tab].title}?</p>`,
      'delete', 'Hapus indikator', tab, entry));
  },
  async copy(type) {
    const value = url(types[type].path, true);
    try { await navigator.clipboard.writeText(value); showToast('URL feed disalin.'); }
    catch { open('Salin URL feed', `<p>Salin alamat ini ke URI of external resource.</p><pre class="wrap-code">${esc(value)}</pre>`); }
  }
};

document.addEventListener('click', event => {
  const target = event.target.closest('[data-act]');
  if (target) void actions[target.dataset.act]?.(target.dataset.id);
});

document.addEventListener('submit', async event => {
  const current = event.target;
  if (!current.dataset.action) return;
  event.preventDefault();
  const submit = current.querySelector('[type="submit"]');
  const problem = current.querySelector('[data-error]');
  submit.disabled = true;
  problem.textContent = '';
  try {
    if (!feeds) throw new Error('Muat ulang Artefact sebelum mengubah feed.');
    if (current.dataset.action === 'add') {
      const data = Object.fromEntries(new FormData(current));
      const type = data.type;
      const entry = normalize(type, data.value);
      if (!entry) throw new Error('Format indikator tidak valid untuk tipe ini.');
      if (feeds[type].includes(entry)) throw new Error('Indikator sudah ada di feed.');
      await write({ ...feeds, [type]: [...feeds[type], entry] });
      tab = type;
      showToast('Indikator dipublikasikan ke ' + types[type].path);
    } else {
      const { type, entry } = current.dataset;
      await write({ ...feeds, [type]: feeds[type].filter(item => item !== entry) });
      showToast('Indikator dihapus dari feed.');
    }
    if (dialog.open && dialog.contains(current)) dialog.close();
    render();
  } catch (err) { problem.textContent = err.message; }
  finally { submit.disabled = false; }
});

$('#side').innerHTML = `<a class="brand" href="/"><span class="mark">A</span><span>Artefact<small>Threat Feed Publisher</small></span></a>
  <nav><div class="nav-group">Artefact</div><a class="active" aria-current="page" href="/"><b aria-hidden="true">▤</b>Threat Feeds</a>
  <div class="nav-group">Aplikasi terkait</div><a href="${esc(config.partner)}" target="_blank" rel="noopener"><b aria-hidden="true">⌘</b>Firewall Simulator</a></nav>
  <div class="sidefoot">Endpoint TXT<br>IP · Domain · Malware Hash</div>`;
$('#breadcrumb').innerHTML = 'Artefact &nbsp;/&nbsp; <strong>Threat Feeds</strong>';
render();
await load();
render();
