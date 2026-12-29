import { types, normalize, ipNumber, ipBounds, evaluate } from '/rules.mjs';

const $ = selector => document.querySelector(selector);
const main = $('#main');
const dialog = $('#dialog');
const pages = {
  home: ['⌂', 'Overview'], connectors: ['⌘', 'External Connectors'],
  policies: ['≡', 'Firewall Policy'], dns: ['◎', 'DNS Filter'], av: ['✚', 'AntiVirus'], traffic: ['▥', 'Traffic Logs']
};
const labels = { ip: 'IP', domain: 'DNS', hash: '#' };
const config = await fetch('/api/config').then(response => response.json());
const key = 'artefact-lab-v1-' + (config.hosted ? 'hosted' : 'local');
const blank = () => ({
  connectors: [], profiles: [], logs: [],
  policies: [
    { id: '101', name: 'Users to Internet', from: 'LAN', to: 'WAN', source: 'any', destination: 'any', service: 'ALL', action: 'ACCEPT', dns: '', av: '', inspection: 'certificate', enabled: true, log: true },
    { id: '102', name: 'Guest DNS', from: 'Guest', to: 'WAN', source: 'any', destination: 'any', service: 'DNS', action: 'ACCEPT', dns: '', av: '', inspection: 'certificate', enabled: true, log: true }
  ]
});
function readState() {
  const stored = JSON.parse(localStorage.getItem(key));
  if (stored === null) return blank();
  if (!['connectors', 'profiles', 'policies', 'logs'].every(name => Array.isArray(stored[name]))) {
    throw new Error('Data simulator tidak valid.');
  }
  return stored;
}
let state;
try { state = readState(); } catch (error) {
  state = blank();
  queueMicrotask(() => showStorageError(error));
}

function withState(update) {
  if (!navigator.locks) throw new Error('Buka simulator melalui 127.0.0.1 di browser yang mendukung Web Locks.');
  return navigator.locks.request(key, () => {
    state = readState();
    const result = update();
    if (result !== false) localStorage.setItem(key, JSON.stringify(state));
    return result;
  });
}

let page = 'home';
let logTab = 'traffic';
let lastResult = null;
let trafficDraft = null;
let toastTimer;
let editorSequence = 0;
let editorBaseline;
let pendingRender = false;

const sources = {
  ip: 'https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/891236/ip-address-threat-feed',
  domain: 'https://docs.fortinet.com/document/fortigate/7.6.1/administration-guide/195303/domain-name-external-feed',
  hash: 'https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/913906/malware-hash-external-feed',
  feeds: 'https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/379433/configuring-a-threat-feed'
};

const labs = {
  ip: {
    title: 'Blokir tujuan berdasarkan IP', route: 'policies', icon: 'IP', connector: 'SOC-IP-Blacklist',
    setup: 'Buat policy DENY, pilih feed IP sebagai Destination, lalu pindahkan policy di atas Users to Internet.',
    expected: 'DENY tercatat sebagai keputusan firewall policy.'
  },
  domain: { connector: 'SOC-Domain-Blacklist' },
  hash: { connector: 'SOC-Hash-Blacklist' }
};

function esc(value = '') {
  return String(value).replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
}

function button(label, act, id = '', extra = 'secondary') {
  return `<button type="button" class="${extra}" data-act="${act}" data-id="${esc(id)}">${esc(label)}</button>`;
}

function link(label, target, kind = 'secondary') {
  return `<a class="${kind}" href="${routeUrl(target)}">${esc(label)}</a>`;
}

function routeUrl(target) {
  if (target === 'home') return '/';
  return '/firewall#' + target;
}

function currentPage() {
  const section = location.hash.slice(1);
  if (location.pathname === '/firewall') return Object.hasOwn(pages, section) ? section : 'connectors';
  return 'home';
}

function badge(label, tone = 'neutral') {
  return `<span class="badge ${tone}">${esc(label)}</span>`;
}

function verdict(action) {
  return badge(action, action === 'ACCEPT' ? 'ok' : action === 'MONITOR' ? 'warn' : 'bad');
}

function defaultFeed(type) {
  return config.hosted ? '' : new URL(types[type].path, config.partner).href;
}

function artefactLink(label = 'Buka Artefact', kind = 'secondary') {
  return `<a class="${kind}" href="${esc(config.partner)}" target="_blank" rel="noopener">${esc(label)}</a>`;
}

function flash(message) {
  $('#toast').textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('#toast').textContent = ''; }, 4200);
}

function pageHead(title, summary, action = '') {
  return `<div class="page-head"><div><h1>${title}</h1><p>${summary}</p></div>${action}</div>`;
}

function identity(type, title = types[type].title, subtitle = '') {
  return `<div class="card-identity"><span class="icon ${type}">${labels[type]}</span><div><h3>${esc(title)}</h3>${subtitle ? `<div class="tagline">${esc(subtitle)}</div>` : ''}</div></div>`;
}

function empty(text) { return `<div class="empty">${esc(text)}</div>`; }

function table(headers, rows, className = '') {
  return `<div class="table-wrap ${className}"><table><thead><tr>${headers.map(header => `<th scope="col">${header}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}

function tabs(items) {
  return `<div class="tabs" role="group">${items.map(([label, act, id, selected]) =>
    `<button class="tab" type="button" data-act="${act}" data-id="${id}" aria-pressed="${selected}">${esc(label)}</button>`
  ).join('')}</div>`;
}

function navigation() {
  const nav = keys => keys.map(item => `<a href="${routeUrl(item)}" ${page === item ? 'aria-current="page"' : ''}>${pages[item][1]}</a>`).join('');
  $('#side').innerHTML = `<a class="brand" href="/">Firewall Simulator</a>
    <nav aria-label="Menu firewall">
      ${nav(['home', 'policies'])}
      <details class="nav-section" open><summary>Security Profiles</summary><div class="nav-sub">${nav(['dns', 'av'])}</div></details>
      ${nav(['connectors', 'traffic'])}
    </nav>`;
  const prefix = ['dns', 'av'].includes(page) ? 'Security Profiles' : 'Firewall Simulator';
  $('#breadcrumb').textContent = `${prefix} / ${pages[page][1]}`;
}

function overview() {
  const synced = state.connectors.filter(item => item.enabled && item.status === 'OK').length;
  return pageHead('Overview', 'Status konfigurasi dan sinkronisasi feed.', artefactLink()) + `
    <dl class="overview-summary">
      <div><dt>Policy</dt><dd>${state.policies.length}</dd></div>
      <div><dt>Connector sinkron</dt><dd>${synced} dari ${state.connectors.length}</dd></div>
      <div><dt>Traffic uji</dt><dd>${state.logs.length}</dd></div>
    </dl>
    <section class="panel block"><h2>${labs.ip.title}</h2>
      <div class="actions spaced">${button('Buka latihan IP', 'scenario', 'ip')}${link('Traffic Logs', 'traffic')}</div>
    </section>
    <div class="overview-tools block">${button('Reset konfigurasi simulator', 'reset', '', 'secondary mini')}</div>`;
}

function connectorsPage() {
  const cards = state.connectors.map(item => {
    const type = item.type;
    const tone = !item.enabled ? 'neutral' : item.status === 'OK' ? 'ok' : item.status === 'Gagal' ? 'bad' : 'warn';
    return `<article class="card">
      <div class="card-head">${identity(type, item.name, types[type].title)}${badge(item.enabled ? item.status : 'Nonaktif', tone)}</div>
      <div class="endpoint mono">${esc(item.uri)}</div>
      <p>${item.entries.length} entri · refresh setiap ${item.interval} menit<br>Terakhir sukses ${item.synced ? esc(time(item.synced)) : '—'}</p>
      ${item.error ? `<p class="form-error">${esc(item.error)}. Snapshot terakhir dipertahankan.</p>` : ''}
      <div class="actions">${button('Refresh now', 'refresh', item.id, 'secondary mini')}${button('View Entries', 'entries', item.id, 'secondary mini')}${button('Edit', 'edit-connector', item.id, 'secondary mini')}</div></article>`;
  }).join('');
  return pageHead('External Connectors', 'Satu connector menarik satu endpoint TXT. Pilih tipe yang sesuai dengan isi feed.',
    `<div class="actions">${config.hosted ? '' : button('Hubungkan 3 feed lokal', 'connect-local', '', 'primary')}
    ${button('Create New', 'new-connector', '', config.hosted ? 'primary' : 'secondary')}</div>`) +
    `<div class="callout"><strong>Update method · External Feed (Pull)</strong><br>Simulator menyimpan snapshot hasil penarikan. Connector terjadwal menarik feed selama simulator terbuka. Gunakan Refresh now saat presentasi.</div>
    <section class="block">${cards ? `<div class="grid three">${cards}</div>` : `<div class="panel">${empty('Belum ada connector. Salin URL TXT dari aplikasi Artefact, lalu tempel di URI of external resource.')}</div>`}</section>
    <section class="block"><div class="section-head"><h2>Hubungkan feed Artefact</h2>${artefactLink()}</div><div class="grid three">${Object.keys(types).map(type => `
      <article class="card"><div class="card-head">${identity(type, types[type].title, types[type].path)}</div>
      <div class="actions">${button('Buat connector', 'new-connector', type, 'secondary mini')}</div></article>`).join('')}</div></section>`;
}

function policyPage() {
  const selName = id => id === 'any' ? 'all' : id.startsWith('ip:') ? id.slice(3) : state.connectors.find(item => item.id === id)?.name ?? 'Feed tidak tersedia';
  const profileLabel = (kind, id, label) => {
    const profile = state.profiles.find(item => item.kind === kind && item.id === id);
    const name = profile
      ? `<span class="profile-tag profile-tag--${kind}">${esc(profile.name)}</span>`
      : '<span>—</span>';
    return `<span class="profile-line"><span>${label}</span>${name}</span>`;
  };
  const rows = state.policies.map((item, index) => `<tr>
    <td class="policy-order">${index + 1} ${index > 0 ? button('Naik', 'move-up', item.id, 'secondary mini') : ''}</td>
    <td><strong>${esc(item.name)}</strong><br><span class="dim">${item.from} → ${item.to} · ${item.service}</span></td>
    <td>${esc(selName(item.source))}</td><td>${esc(selName(item.destination))}</td>
    <td>${verdict(item.action)} ${item.enabled ? '' : badge('Nonaktif')}</td>
    <td class="dim">
      ${profileLabel('dns', item.dns, 'DNS')}
      ${profileLabel('av', item.av, 'AV')}
    </td>
    <td>${button('Edit', 'edit-policy', item.id, 'secondary mini')}</td></tr>`);
  rows.push(`<tr><td>—</td><td><strong>Implicit Deny</strong></td><td>all</td><td>all</td><td>${verdict('DENY')}</td><td colspan="2" class="dim">Jika tidak ada policy yang cocok</td></tr>`);
  return pageHead('Firewall Policy', 'Policy diperiksa dari atas. Rule pertama yang cocok menentukan apakah traffic dapat lanjut ke inspeksi.',
    button('Create New', 'new-policy', '', 'primary')) +
    table(['Urutan', 'Policy', 'Source', 'Destination', 'Action', 'Security Profiles', 'Aksi'], rows) +
    `<div class="block callout">Untuk memblokir feed IP, pilih connector IP sebagai Source atau Destination pada policy DENY dan taruh di atas policy ACCEPT yang mencakup traffic tersebut.</div>`;
}

function profilePage(kind) {
  const dns = kind === 'dns';
  const type = dns ? 'domain' : 'hash';
  const heading = dns ? 'DNS Filter' : 'AntiVirus';
  const rows = state.profiles.filter(item => item.kind === kind).map(item => {
    const name = state.connectors.find(connector => connector.id === item.connector)?.name || '—';
    const uses = state.policies.filter(rule => rule.action === 'ACCEPT' && rule[kind] === item.id)
      .map(rule => rule.name + (rule.enabled ? '' : ' (nonaktif)'));
    return `<tr><td><strong>${esc(item.name)}</strong></td><td>${esc(name)}</td><td>${verdict(item.action)}</td>
      <td>${item.enabled ? badge('Aktif', 'ok') : badge('Nonaktif')}</td><td>${esc(uses.join(', ') || 'Belum dipasang')}</td>
      <td><div class="actions">${button('Edit', 'edit-profile', item.id, 'secondary mini')}${button('Pasang ke policy', 'attach-profile', item.id, 'secondary mini')}</div></td></tr>`;
  });
  const summary = dns ? 'Profil inspeksi query DNS.' : 'Profil inspeksi file.';
  return pageHead(heading, summary, button('Create New', 'new-profile', kind, 'primary')) +
    (rows.length ? table(['Profil', dns ? 'Remote Category' : 'External block list', 'Action', 'Status', 'Policy', 'Aksi'], rows) : `<div class="panel">${empty('Belum ada profil ' + heading + '.')}</div>`) +
    `<p class="spaced"><a href="${sources[type]}" target="_blank" rel="noopener">Referensi Fortinet · ${heading}</a></p>`;
}

function time(timestamp) {
  return new Intl.DateTimeFormat('id-ID', { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(timestamp));
}

const interfaces = [['LAN','LAN'], ['WAN','WAN'], ['Guest','Guest'], ['DMZ','DMZ']];
const services = ['ALL', 'DNS', 'HTTP', 'HTTPS', 'SSH', 'ICMP'].map(item => [item, item]);

function options(items, selected) {
  return items.map(([value, label]) => `<option value="${esc(value)}" ${value === selected ? 'selected' : ''}>${esc(label)}</option>`).join('');
}

function select(label, name, items, selected = '', cls = '') {
  return `<label class="${cls}">${label}<select name="${name}">${options(items, selected)}</select></label>`;
}

function field(label, name, value = '', props = '', cls = '') {
  return `<label class="${cls}">${label}<input name="${name}" value="${esc(value)}" ${props}></label>`;
}

function toggle(label, name, enabled) {
  return `<label class="toggle"><input type="checkbox" name="${name}" ${enabled ? 'checked' : ''}>${label}</label>`;
}

function trafficPage() {
  const traffic = trafficDraft ?? { from:'LAN', to:'WAN', src:'10.10.10.25', dst:'192.0.2.10', service:'HTTPS', domain:'', hash:'' };
  const events = state.logs.flatMap(log => log.events.map(event => [log, event]));
  const rows = logTab === 'traffic'
    ? state.logs.filter(log => log.visible).map(log => `<tr><td>${esc(time(log.time))}</td><td><code>${esc(log.src)}</code> → <code>${esc(log.dst)}</code><br><span class="dim">${log.service}</span></td><td>${esc(log.policy)}</td><td>${verdict(log.action)}</td><td>${button('Detail', 'log', log.id, 'secondary mini')}</td></tr>`)
    : events.map(([log, event]) => `<tr><td>${esc(time(log.time))}</td><td>${esc(event.type)}<br><code>${esc(event.indicator)}</code></td><td>${esc(event.profile)}</td><td>${verdict(event.action)}</td><td>${button('Detail', 'log', log.id, 'secondary mini')}</td></tr>`);
  return pageHead('Traffic Logs', 'Buat traffic sintetis dan periksa policy serta Security Profile yang menentukan hasilnya.') +
    `<div class="grid split"><section class="panel"><div class="section-head"><h2>Simulasikan traffic</h2></div>
    <div class="actions spaced">${button('Contoh IP', 'sample', 'ip', 'secondary mini')}</div>
    <form id="traffic-form" class="spaced"><div class="form-grid">
      ${select('Incoming Interface', 'from', interfaces, traffic.from)}${select('Outgoing Interface', 'to', interfaces, traffic.to)}
      ${field('Source IPv4', 'src', traffic.src, 'required maxlength="15"')}${field('Destination IPv4', 'dst', traffic.dst, 'required maxlength="15"')}
      ${select('Service', 'service', services.slice(1), traffic.service, 'full')}
      ${field('Query domain (DNS)', 'domain', traffic.domain, 'maxlength="253"', 'full')}${field('Hash file (HTTP / HTTPS)', 'hash', traffic.hash, 'maxlength="64"', 'full')}
      </div><p class="form-error" data-error role="alert"></p><button class="primary" type="submit">Jalankan traffic</button></form>
    ${lastResult ? `<div class="result" role="status">${verdict(lastResult.action)} <strong>${esc(lastResult.policy)}</strong><p>${esc(lastResult.reason)}</p>${lastResult.indicator ? `<code>${esc(lastResult.indicator)}</code>` : ''}</div>` : ''}</section>
    <section class="panel"><div class="section-head"><h2>Hasil inspeksi</h2></div>
    ${tabs([['Forward Traffic', 'log-tab', 'traffic', logTab === 'traffic'], ['Security Events', 'log-tab', 'security', logTab === 'security']])}
    <div class="spaced">${rows.length ? table(['Waktu', logTab === 'traffic' ? 'Traffic' : 'Security event', logTab === 'traffic' ? 'Policy' : 'Profil', 'Action', 'Aksi'], rows, 'log-table') : empty('Belum ada log untuk tampilan ini.')}</div>
    </section></div>`;
}

function render() {
  page = currentPage();
  navigation();
  const content = { home: overview, connectors: connectorsPage, policies: policyPage, dns: () => profilePage('dns'), av: () => profilePage('av'), traffic: trafficPage };
  main.innerHTML = content[page]();
}

function openDialog(title, body) {
  editorSequence += 1;
  editorBaseline = undefined;
  dialog.classList.toggle('policy-dialog', title.endsWith('Firewall Policy'));
  dialog.innerHTML = `<div class="dialog-head"><h2 id="dialog-title">${esc(title)}</h2>${button('Tutup', 'close', '', 'secondary mini')}</div><div class="dialog-body">${body}</div>`;
  if (!dialog.open) dialog.showModal();
}

function form(inner, kind, id = '', footer = '') {
  return `<form data-form="${kind}" data-id="${esc(id)}"><div class="editor-fields"><div class="form-grid">${inner}</div>${footer}
    <p class="form-error" data-error role="alert"></p></div><div class="form-actions">${button('Batal', 'close')}<button type="submit" class="primary">${kind === 'attach-profile' ? 'Lanjut' : 'Simpan'}</button></div></form>`;
}

function connectorEditor(id, type = 'ip') {
  const old = state.connectors.find(item => item.id === id);
  type = old?.type ?? type;
  openDialog(old ? 'Edit External Connector' : 'Create External Connector', form(
    select('Threat Feed Type', 'type', Object.entries(types).map(([key, value]) => [key, value.title]), type, 'full')
    + field('Name', 'name', old?.name ?? labs[type].connector, 'required maxlength="70"', 'full')
    + field('URI of external resource', 'uri', old?.uri ?? defaultFeed(type), 'type="url" required maxlength="1000" placeholder="Tempel URL TXT dari Artefact"', 'full')
    + field('Refresh interval (menit)', 'interval', old?.interval ?? 1, 'type="number" min="1" max="43200" required')
    + toggle('Enabled', 'enabled', old?.enabled ?? true), 'connector', id,
    `<p class="note">Salin URL TXT dari aplikasi Artefact. ${artefactLink('Buka Artefact', 'secondary mini')}</p>`));
  rememberEditor('connector', old);
  const edit = dialog.querySelector('form');
  edit.elements.type.addEventListener('change', () => {
    edit.elements.name.value = labs[edit.elements.type.value].connector;
    if (!old) edit.elements.uri.value = defaultFeed(edit.elements.type.value);
  });
}

function policyEditor(id, attachment) {
  const old = state.policies.find(item => item.id === id);
  const rule = { ...(old ?? { name: '', from: 'LAN', to: 'WAN', source: 'any', destination: 'any', service: 'ALL', action: 'ACCEPT', dns: '', av: '', inspection: 'certificate', enabled: true, log: true }) };
  if (attachment) rule[attachment.kind] = attachment.id;
  const addrOptions = [['any','all'], ['custom','IPv4/CIDR manual'], ...state.connectors.filter(item => item.type === 'ip').map(item => [item.id, item.name])];
  const profileOptions = kind => [['', 'None'], ...state.profiles.filter(item => item.kind === kind)
    .map(item => [item.id, item.name + (item.enabled ? '' : ' (nonaktif)')])];
  const profileField = (label, kind) => {
    const choices = profileOptions(kind);
    return '<div>' + select(label, kind, choices, rule[kind] ?? '') + (choices.length === 1
      ? `<p class="note">Belum ada profil. ${link('Buat profil ' + label, kind, 'inline-link')}</p>` : '') + '</div>';
  };
  const address = (label, key) => {
    const manual = rule[key].startsWith('ip:');
    return select(label, key, addrOptions, manual ? 'custom' : rule[key])
      + field(label + ' manual', key + 'Manual', manual ? rule[key].slice(3) : '', 'placeholder="192.0.2.0/24" maxlength="35"');
  };
  openDialog(old ? 'Edit Firewall Policy' : 'Create Firewall Policy', form(
    field('Name', 'name', rule.name, 'required maxlength="70"', 'full')
    + select('Incoming Interface', 'from', interfaces, rule.from) + select('Outgoing Interface', 'to', interfaces, rule.to)
    + address('Source', 'source') + address('Destination', 'destination')
    + select('Service', 'service', services, rule.service)
    + select('Action', 'action', [['ACCEPT','ACCEPT'], ['DENY','DENY']], rule.action)
    + '<fieldset class="profile-fields full"><legend>Security Profiles</legend>'
    + '<p class="note" data-policy-inspection></p><div class="form-grid">'
    + profileField('DNS Filter', 'dns') + profileField('AntiVirus', 'av')
    + select('SSL Inspection', 'inspection', [['certificate','Certificate Inspection'], ['deep','Deep Inspection']], rule.inspection ?? 'certificate', 'full')
    + '</div></fieldset>'
    + toggle('Policy aktif', 'enabled', rule.enabled) + toggle('Log Allowed Traffic', 'log', rule.log),
    'policy', id, old ? '' : `<p class="note">Policy baru masuk ke urutan terakhir. Gunakan Naik untuk mengubah prioritasnya.</p>`));
  rememberEditor('policy', old);
  const edit = dialog.querySelector('form');
  const refresh = () => {
    for (const key of ['source', 'destination']) {
      const manual = edit.elements[key + 'Manual'];
      const selected = edit.elements[key].value === 'custom';
      manual.disabled = !selected;
      manual.required = selected;
      manual.closest('label').hidden = !selected;
      manual.closest('label').style.display = selected ? '' : 'none';
    }
    const accepting = edit.elements.namedItem('action').value === 'ACCEPT';
    edit.querySelector('.profile-fields').disabled = !accepting;
    edit.elements.namedItem('log').disabled = !accepting;
    edit.querySelector('[data-policy-inspection]').textContent = accepting
      ? 'Pilih profil yang akan memeriksa traffic yang cocok dengan policy ini.'
      : 'Ubah Action ke ACCEPT untuk memasang profil keamanan.';
  };
  edit.addEventListener('change', refresh);
  refresh();
}

function profileEditor(kind, id) {
  const old = state.profiles.find(item => item.id === id);
  const dns = kind === 'dns';
  const type = dns ? 'domain' : 'hash';
  const feeds = [['','Pilih connector'], ...state.connectors.filter(item => item.type === type).map(item => [item.id, item.name])];
  openDialog((old ? 'Edit ' : 'Create ') + (dns ? 'DNS Filter' : 'AntiVirus'), form(
    field('Name', 'name', old?.name ?? (dns ? 'SOC-DNS-Filter' : 'SOC-AntiVirus'), 'required maxlength="70"', 'full')
    + select(dns ? 'Remote Categories' : 'External malware block list', 'connector', feeds, old?.connector ?? '', 'full')
    + select('Action', 'action', [['BLOCK','Block'], ['MONITOR','Monitor']], old?.action ?? 'BLOCK')
    + toggle(dns ? 'Remote Category aktif' : 'Use external malware block list', 'enabled', old?.enabled ?? true)
    + '<input type="hidden" name="kind" value="' + kind + '">', 'profile', id,
    feeds.length === 1 ? `<p class="note">Buat connector ${types[type].title} lewat ${link('External Connectors', 'connectors', 'secondary mini')}.</p>` : ''));
  rememberEditor('profile', old);
}

function attachProfile(id) {
  const profile = state.profiles.find(item => item.id === id);
  if (!profile) return;
  const choices = state.policies.filter(rule => rule.action === 'ACCEPT')
    .map(rule => [rule.id, rule.name + (rule.enabled ? '' : ' (nonaktif)')]);
  choices.push(['', 'Policy baru']);
  openDialog('Pasang ' + profile.name, form(
    select('Pilih policy ACCEPT', 'policyId', choices, choices[0][0], 'full'), 'attach-profile', id));
}

function showScenario(type) {
  if (type !== 'ip') return;
  const lab = labs.ip;
  const ioc = types[type].sample;
  const connector = state.connectors.find(item => item.type === type && item.enabled && item.entries.includes(ioc));
  const verified = state.logs.some(log => log.indicator === ioc && log.action === 'DENY');
  const decision = evaluate(state, sampleTraffic(type));
  const active = decision.indicator === ioc && decision.action === 'DENY';
  const steps = [
    [connector, 'Masukkan IOC ini di aplikasi Artefact, lalu salin URL TXT.'],
    [connector, 'Buat connector ' + types[type].title + ', masukkan URL feed dan cek View Entries.'],
    [active, lab.setup],
    [verified, 'Jalankan traffic contoh. ' + lab.expected]
  ];
  openDialog(lab.title, `<div class="endpoint mono">${ioc}</div><ol class="checklist">${steps.map(([done, text], index) =>
    `<li><span class="step ${done ? 'done' : ''}">${done ? '✓' : index + 1}</span><span>${esc(text)}</span></li>`
  ).join('')}</ol><div class="form-actions">${artefactLink()}${link('Pengaturan firewall', lab.route)}${button('Isi traffic uji', 'sample', type, 'primary')}</div>`);
}

function showLog(log) {
  openDialog('Detail traffic', `<div class="actions">${verdict(log.action)}<strong>${esc(log.policy)}</strong></div>
    <p class="spaced">${esc(log.reason)}</p><div class="endpoint mono">${esc(log.src)} → ${esc(log.dst)} · ${log.service}</div>
    ${log.domain ? `<p class="spaced">Query DNS · <code>${esc(log.domain)}</code></p>` : ''}
    ${log.hash ? `<p class="spaced">Hash file · <code>${esc(log.hash)}</code></p>` : ''}
    ${log.events.length ? `<ul>${log.events.map(event => `<li>${esc(event.type)} · ${esc(event.profile)} · ${esc(event.connector)} · ${event.action}</li>`).join('')}</ul>` : ''}`);
}

function uid() {
  return crypto.randomUUID();
}

const collections = { connector: 'connectors', policy: 'policies', profile: 'profiles' };
const connectorConfig = ['name', 'type', 'uri', 'enabled', 'interval'];

function configSnapshot(kind, item) {
  if (!item) return null;
  return JSON.stringify(kind === 'connector' ? connectorConfig.map(field => item[field]) : item);
}

function rememberEditor(kind, item) {
  editorBaseline = configSnapshot(kind, item);
}

function upsert(items, item) {
  const index = items.findIndex(existing => existing.id === item.id);
  if (index >= 0) items[index] = item;
  else items.push(item);
}

async function connectLocalFeeds() {
  if (config.hosted) return;
  const connectors = await withState(() => Object.keys(types).map(type => {
    const uri = defaultFeed(type);
    const existing = state.connectors.find(item => item.type === type && item.uri === uri && item.enabled);
    if (existing) return existing.id;
    const base = labs[type].connector;
    let name = base;
    let suffix = 2;
    while (state.connectors.some(item => item.name.toLowerCase() === name.toLowerCase())) {
      name = base + ' ' + suffix;
      suffix += 1;
    }
    const connector = { id: uid(), type, name, uri, enabled: true, interval: 1,
      entries: [], status: 'Menunggu', synced: 0, attempted: 0 };
    state.connectors.push(connector);
    return connector.id;
  }));
  render();
  await Promise.all(connectors.map(id => refreshConnector(id)));
  const synced = state.connectors.filter(item => connectors.includes(item.id) && item.status === 'OK').length;
  flash(synced + '/3 feed lokal tersinkron. Cek View Entries pada setiap connector.');
}

async function refreshConnector(id, announced = false, scheduled = false) {
  const token = uid();
  const item = await withState(() => {
    const connector = state.connectors.find(entry => entry.id === id);
    if (!connector?.enabled) {
      if (announced) flash('Aktifkan connector sebelum refresh.');
      return false;
    }
    const now = Date.now();
    if (scheduled && now - (connector.attempted || 0) < connector.interval * 60000) return false;
    connector.attempted = now;
    connector.refreshToken = token;
    return connector;
  });
  if (!item) return;

  let result;
  try {
    const uri = new URL(item.uri);
    if (uri.origin === location.origin) throw new Error('Perbarui URI dengan URL dari aplikasi Artefact yang terpisah');
    const paired = uri.origin === new URL(config.partner).origin;
    const target = paired ? new URL('/api/pull', location.origin) : uri;
    if (paired) {
      target.searchParams.set('path', uri.pathname);
      if (uri.searchParams.has('lab')) target.searchParams.set('lab', uri.searchParams.get('lab'));
    }
    const response = await fetch(target, { cache: 'no-store', signal: AbortSignal.timeout(9000) });
    if (!response.ok) throw new Error(paired ? await response.text() : 'HTTP ' + response.status);
    if (!response.headers.get('content-type')?.includes('text/plain')) throw new Error('Sumber harus merespons sebagai text/plain');
    const text = await response.text();
    if (text.length > 120000) throw new Error('Feed melebihi batas ukuran lab');
    const entries = [];
    let invalid = 0;
    for (const line of text.split(/\r?\n/)) {
      const clean = line.trim();
      if (!clean || clean.startsWith('#')) continue;
      const entry = normalize(item.type, clean);
      if (entry) entries.push(entry);
      else invalid += 1;
    }
    if (invalid && !entries.length) throw new Error('Isi feed tidak sesuai tipe connector');
    result = { entries: [...new Set(entries)], invalid, synced: Date.now(), status: 'OK', error: '' };
  } catch (error) {
    result = { status: 'Gagal', error: error.message };
  }
  const applied = await withState(() => {
    const latest = state.connectors.find(entry => entry.id === id);
    if (latest?.refreshToken !== token) return false;
    Object.assign(latest, result);
    delete latest.refreshToken;
    return true;
  });
  if (!applied) return;
  if (announced) flash(result.error ? 'Refresh gagal · ' + result.error : item.name + ' · ' + result.entries.length + ' entri ditarik');
  if ((page === 'connectors' || page === 'home') && !dialog.open) render();
}

setInterval(() => {
  for (const item of state.connectors) {
    if (item.enabled && Date.now() - (item.attempted || 0) >= item.interval * 60000) {
      void refreshConnector(item.id, false, true).catch(showStorageError);
    }
  }
}, 1000);

function sampleTraffic(type) {
  const traffic = { from:'LAN', to:'WAN', src:'10.10.10.25', dst:'192.0.2.10', service:'HTTP', domain:'', hash:'' };
  if (type === 'ip') { traffic.dst = types.ip.sample; traffic.service = 'HTTPS'; }
  if (type === 'domain') { traffic.dst = '192.0.2.53'; traffic.service = 'DNS'; traffic.domain = types.domain.sample; }
  if (type === 'hash') traffic.hash = types.hash.sample;
  return traffic;
}

function loadSample(type) {
  trafficDraft = sampleTraffic(type);
  lastResult = null;
  if (page === 'traffic') render();
  else go('traffic');
}

function trafficValues(form) {
  return Object.fromEntries(new FormData(form));
}

function go(target) {
  history.pushState(null, '', routeUrl(target));
  $('#side').classList.remove('open');
  $('.menu').setAttribute('aria-expanded', 'false');
  if (dialog.open) dialog.close();
  render();
  main.focus();
}

const acts = {
  menu() {
    const open = $('#side').classList.toggle('open');
    $('.menu').setAttribute('aria-expanded', String(open));
  },
  close() { dialog.close(); },
  scenario: showScenario,
  sample(id) { if (dialog.open) dialog.close(); loadSample(id); },
  'log-tab'(id) {
    logTab = id;
    const current = $('#traffic-form');
    if (current) trafficDraft = trafficValues(current);
    render();
  },
  'connect-local': connectLocalFeeds,
  'new-connector'(id) { connectorEditor('', id || 'ip'); },
  'edit-connector'(id) { connectorEditor(id); },
  refresh(id) { return refreshConnector(id, true); },
  entries(id) {
    const item = state.connectors.find(connector => connector.id === id);
    openDialog('View Entries · ' + item.name, `<p>${item.entries.length} entri di snapshot${item.synced ? ' · ' + esc(time(item.synced)) : ''}
      ${item.invalid ? ' · ' + item.invalid + ' baris tidak valid dilewati' : ''}</p><pre class="wrap-code">${esc(item.entries.join('\n') || 'Snapshot kosong')}</pre>`);
  },
  'new-policy'() { policyEditor(''); },
  'edit-policy': policyEditor,
  async 'move-up'(id) {
    const moved = await withState(() => {
      const index = state.policies.findIndex(item => item.id === id);
      if (index < 1) return false;
      [state.policies[index - 1], state.policies[index]] = [state.policies[index], state.policies[index - 1]];
      return true;
    });
    render();
    if (moved) flash('Urutan policy diperbarui.');
  },
  'new-profile'(kind) { profileEditor(kind, ''); },
  'attach-profile': attachProfile,
  'edit-profile'(id) { profileEditor(state.profiles.find(item => item.id === id).kind, id); },
  log(id) { showLog(state.logs.find(log => log.id === id)); },
  reset() {
    openDialog('Reset konfigurasi simulator', form(
      '<p class="full">Kembalikan connector, security profile, policy, dan traffic log ke kondisi awal. Feed Artefact tetap tersedia.</p>',
      'reset'));
  }
};

function showStorageError(error) {
  flash(error.message || 'Perubahan simulator gagal disimpan.');
}

window.addEventListener('storage', event => {
  if (event.key !== key && event.key !== null) return;
  try {
    state = readState();
    if (dialog.open) {
      pendingRender = true;
      return;
    }
    const trafficForm = $('#traffic-form');
    if (trafficForm) trafficDraft = trafficValues(trafficForm);
    render();
  } catch (error) {
    showStorageError(error);
  }
});

dialog.addEventListener('close', () => {
  if (!pendingRender) return;
  pendingRender = false;
  render();
});

document.addEventListener('click', async event => {
  const button = event.target.closest('[data-act]');
  if (button) {
    try { await acts[button.dataset.act]?.(button.dataset.id); }
    catch (error) { showStorageError(error); }
    return;
  }
  if (event.target === $('.shell') || event.target === main) $('#side').classList.remove('open');
  const anchor = event.target.closest('a');
  if (!anchor || anchor.target || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  const url = new URL(anchor.href);
  if (url.origin !== location.origin || !['/', '/firewall'].includes(url.pathname)) return;
  event.preventDefault();
  go(url.pathname === '/' ? 'home' : url.hash.slice(1) || 'connectors');
});

window.addEventListener('popstate', () => { if (dialog.open) dialog.close(); render(); });

function requireName(value, items, id) {
  const name = value.trim();
  if (!name || items.some(item => item.id !== id && item.name.toLowerCase() === name.toLowerCase())) {
    throw new Error('Masukkan nama yang unik.');
  }
  return name;
}

function submitTraffic(form) {
  const values = trafficValues(form);
  if (ipNumber(values.src.trim()) === null || ipNumber(values.dst.trim()) === null) throw new Error('Isi Source dan Destination dengan IPv4 yang valid.');
  const domain = values.domain ? normalize('domain', values.domain) : '';
  const hash = values.hash ? normalize('hash', values.hash) : '';
  if (values.domain && (!domain || domain.includes('*'))) throw new Error('Masukkan hostname query DNS tanpa wildcard.');
  if (values.hash && !hash) throw new Error('Masukkan hash MD5, SHA-1, atau SHA-256 yang valid.');
  trafficDraft = { ...values, src: values.src.trim(), dst: values.dst.trim(), domain, hash };
  const result = evaluate(state, trafficDraft);
  const policy = state.policies.find(item => item.name === result.policy);
  lastResult = { ...trafficDraft, ...result, id: uid(), time: Date.now(), visible: result.action !== 'ACCEPT' || Boolean(policy?.log) };
  state.logs = [lastResult, ...state.logs].slice(0, 100);
}

document.addEventListener('submit', async event => {
  const form = event.target;
  if (form.id !== 'traffic-form' && !form.dataset.form) return;
  event.preventDefault();
  const error = form.querySelector('[data-error]');
  error.textContent = '';
  const submit = form.querySelector('[type=submit]');
  submit.disabled = true;
  const editorId = editorSequence;
  const id = form.dataset.id || uid();
  const values = Object.fromEntries(new FormData(form));
  const kind = form.dataset.form;
  const baseline = editorBaseline;
  let refresh = null;
  let message = '';
  try {
    if (kind === 'attach-profile') {
      state = readState();
      const profile = state.profiles.find(item => item.id === id);
      if (!profile) throw new Error('Profil ini sudah tidak tersedia.');
      if (values.policyId && !state.policies.some(item => item.id === values.policyId && item.action === 'ACCEPT')) {
        throw new Error('Policy sudah berubah. Buka kembali dialog dan pilih policy ACCEPT.');
      }
      policyEditor(values.policyId, profile);
      return;
    }
    await withState(() => {
      const collection = collections[kind];
      if (collection && form.dataset.id && configSnapshot(kind, state[collection].find(item => item.id === id)) !== baseline) {
        throw new Error('Konfigurasi ini sudah berubah di tab lain. Tutup dan buka kembali form sebelum menyimpan.');
      }
      switch (kind) {
        case 'connector': {
          const old = state.connectors.find(item => item.id === id);
          const uri = new URL(values.uri);
          if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) throw new Error('Gunakan URI HTTP/HTTPS tanpa kredensial di URL.');
          if (uri.origin === location.origin) throw new Error('Gunakan alamat aplikasi Artefact, bukan alamat Firewall Simulator.');
          if (old?.type !== values.type && old && (state.policies.some(item => [item.source, item.destination].includes(id))
            || state.profiles.some(item => item.connector === id))) throw new Error('Lepaskan referensi pada policy atau profil sebelum mengganti tipe connector.');
          const name = requireName(values.name, state.connectors, id);
          const keep = old?.uri === uri.href && old?.type === values.type;
          const item = { ...values, id, name, uri: uri.href, interval: Number(values.interval), enabled: Boolean(values.enabled),
            entries: keep ? old.entries : [], status: keep ? old.status : 'Menunggu', synced: keep ? old.synced : 0, attempted: 0 };
          upsert(state.connectors, item);
          if (item.enabled) refresh = item.id;
          break;
        }
        case 'policy': {
          const name = requireName(values.name, [...state.policies, { id:'implicit', name:'Implicit Deny' }], id);
          for (const key of ['source', 'destination']) {
            if (values[key] !== 'custom') continue;
            const input = values[key + 'Manual'].trim();
            if (!ipBounds(input)) throw new Error('Alamat manual harus IPv4, CIDR, atau rentang IPv4.');
            values[key] = 'ip:' + input;
          }
          const accepting = values.action === 'ACCEPT';
          for (const kind of ['dns', 'av']) {
            if (accepting && values[kind] && !state.profiles.some(item => item.id === values[kind] && item.kind === kind)) {
              throw new Error('Security Profile tidak tersedia. Pilih profil lain.');
            }
          }
          upsert(state.policies, { ...values, id, name,
            dns: accepting ? values.dns || '' : '', av: accepting ? values.av || '' : '',
            inspection: accepting ? values.inspection : 'certificate',
            enabled: Boolean(values.enabled), log: accepting && Boolean(values.log) });
          message = 'Policy disimpan.';
          break;
        }
        case 'profile': {
          const feedType = values.kind === 'dns' ? 'domain' : 'hash';
          if (!state.connectors.some(item => item.id === values.connector && item.type === feedType)) {
            throw new Error('Pilih connector yang masih tersedia dan sesuai dengan tipe profil.');
          }
          const name = requireName(values.name, state.profiles.filter(item => item.kind === values.kind), id);
          upsert(state.profiles, { ...values, id, name, enabled: Boolean(values.enabled) });
          message = 'Security Profile disimpan.';
          break;
        }
        case 'reset': {
          state = blank();
          trafficDraft = null;
          lastResult = null;
          message = 'Simulator kembali ke kondisi awal.';
          break;
        }
        default:
          submitTraffic(form);
      }
    });
    if (message) flash(message);
    if (editorId === editorSequence && dialog.open) dialog.close();
    render();
    if (refresh) void refreshConnector(refresh, true).catch(showStorageError);
  } catch (problem) { error.textContent = problem.message; }
  finally { submit.disabled = false; }
});

render();

