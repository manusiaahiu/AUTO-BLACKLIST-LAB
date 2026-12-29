import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const artefactOrigin = 'http://127.0.0.1:8787';
const firewallOrigin = 'http://127.0.0.1:8788';
const endpoints = [artefactOrigin, firewallOrigin + '/firewall#connectors'];
const env = {
  ...process.env,
  LAB_ARTEFACT_ORIGIN: artefactOrigin,
  LAB_ARTEFACT_LINK: artefactOrigin,
  LAB_FIREWALL_LINK: firewallOrigin,
  LAB_PUBLIC_ORIGIN: '',
  LAB_TLS_CERT: '',
  LAB_TLS_KEY: ''
};
const children = [];
let stopping = false;

function stop(exitCode = 0) {
  if (stopping) return;
  stopping = true;
  process.exitCode = exitCode;
  for (const child of children) child.kill();
}

function launch(file, port) {
  const child = spawn(process.execPath, [fileURLToPath(new URL(file, import.meta.url)), '--host', '127.0.0.1', '--port', String(port)],
    { env, stdio: 'inherit', windowsHide: true });
  children.push(child);
  child.once('error', error => {
    if (!stopping) console.error('Gagal menjalankan server:', error.message);
    stop(1);
  });
  child.once('exit', () => {
    if (!stopping) {
      console.error('Server berhenti. Jika port 8787 atau 8788 sudah terpakai, tutup lab sebelumnya.');
      stop(1);
    }
  });
}

async function check(url, kind) {
  for (let attempt = 0; attempt < 40 && !stopping; attempt += 1) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(400) });
      if (response.ok && response.headers.get('content-type')?.startsWith(kind)) return;
    } catch {}
    await delay(125);
  }
  throw new Error('Endpoint lokal belum siap: ' + url);
}

function openWindowsBrowser(url) {
  const child = spawn('rundll32.exe', ['url.dll,FileProtocolHandler', url],
    { stdio: 'ignore', windowsHide: true });
  child.on('error', () => console.log('Buka di browser: ' + url));
  child.unref();
}

process.on('SIGINT', () => stop());
process.on('SIGTERM', () => stop());

const supportsHttp = typeof fetch === 'function' && typeof Request === 'function'
  && typeof Response === 'function' && typeof globalThis.AbortSignal?.timeout === 'function';
if (!supportsHttp) {
  console.error('Runtime Node.js ini belum menyediakan API HTTP yang dipakai lab. Gunakan Node.js 21 atau lebih baru.');
  process.exitCode = 1;
} else {
  launch('./artefact/artefact.mjs', 8787);
  launch('./firewall/firewall.mjs', 8788);
  try {
    await check(artefactOrigin + '/ip.txt', 'text/plain');
    await check(firewallOrigin + '/api/pull?path=%2Fip.txt', 'text/plain');
    if (!stopping) {
      console.log('\nKedua aplikasi siap dan pull lokal sudah tersambung.');
      console.log('Artefact:           ' + endpoints[0]);
      console.log('Firewall Simulator: ' + endpoints[1]);
      console.log('Tekan Ctrl+C untuk berhenti.\n');
      if (process.platform === 'win32' && !process.argv.includes('--no-browser')) {
        for (const url of endpoints) openWindowsBrowser(url);
      }
    }
  } catch (error) {
    if (!stopping) console.error(error.message);
    stop(1);
  }
}
