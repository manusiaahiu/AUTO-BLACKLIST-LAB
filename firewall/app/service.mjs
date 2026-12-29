import { types, normalize } from './rules.mjs';

const contentTypes = {
  html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8', json: 'application/json; charset=utf-8', txt: 'text/plain; charset=utf-8'
};
const routes = { artefact: ['/', '/artefact'], firewall: ['/', '/firewall'] };
const roomPattern = /^[a-f0-9]{32}$/;
const maxFeedBytes = 120000;

function response(body, kind, status = 200, headers = {}) {
  return new Response(body, { status, headers: {
    'Content-Type': contentTypes[kind], 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', ...headers
  } });
}

function feedType(path) {
  return Object.keys(types).find(type => types[type].path === path || (type === 'domain' && path === '/domain/txt'));
}

async function publish(request, storage, key, context, url) {
  if (request.headers.get('origin') !== url.origin || !request.headers.get('content-type')?.startsWith('application/json')
    || (context.hosted && !request.headers.get('oai-authenticated-user-id'))) {
    return response('Buka halaman Artefact untuk mengubah feed.', 'txt', 403);
  }
  const body = await request.text();
  if (body.length > maxFeedBytes) return response('Feed terlalu besar.', 'txt', 413);
  let input;
  try { input = JSON.parse(body); } catch { return response('JSON tidak valid.', 'txt', 400); }
  if (!input || typeof input !== 'object') return response('Feed tidak valid.', 'txt', 400);
  const next = {};
  for (const type of Object.keys(types)) {
    if (!Array.isArray(input[type]) || input[type].length > 1000 || input[type].some(entry =>
      typeof entry !== 'string' || entry.length > 253 || !normalize(type, entry))) {
      return response('Ada entri ' + type + ' yang tidak valid.', 'txt', 400);
    }
    next[type] = [...new Set(input[type].map(entry => normalize(type, entry)))];
  }
  await storage.put(key, JSON.stringify(next));
  return response(JSON.stringify(next), 'json');
}

async function readArtefact(request, url, context) {
  const feed = feedType(url.pathname);
  if (!feed && url.pathname !== '/api/artefact') return response('Not found', 'txt', 404);
  const room = context.hosted ? url.searchParams.get('lab') : 'local';
  if (!room || (context.hosted && !roomPattern.test(room))) return response('ID lab diperlukan.', 'txt', 400);
  const key = 'artefact-' + room;
  if (request.method === 'POST' && !feed) return publish(request, context.storage, key, context, url);
  if (request.method !== 'GET' && !(request.method === 'HEAD' && feed)) return response('Method not allowed', 'txt', 405);
  const saved = await context.storage.get(key);
  const list = saved ? JSON.parse(saved)
    : Object.fromEntries(Object.entries(types).map(([type, config]) => [type, [config.initial]]));
  if (!feed) return response(JSON.stringify(list), 'json');
  const items = list[feed];
  return response(request.method === 'HEAD' ? null : items.length ? items.join('\n') + '\n' : '', 'txt');
}

async function pull(url, context) {
  const path = url.searchParams.get('path');
  const room = url.searchParams.get('lab');
  if (!path || !feedType(path) || (context.hosted && !roomPattern.test(room ?? ''))) {
    return response('Gunakan URL TXT dari aplikasi Artefact yang terhubung.', 'txt', 400);
  }
  if (context.hosted && !context.token) return response('Akses layanan Artefact belum dikonfigurasi.', 'txt', 503);
  const upstream = new URL(path, context.upstream);
  if (room && context.hosted) upstream.searchParams.set('lab', room);
  const headers = context.hosted ? { 'OAI-Sites-Authorization': 'Bearer ' + context.token } : {};
  try {
    const result = await (context.fetcher ?? fetch)(upstream, { headers, redirect: 'error', signal: AbortSignal.timeout(7000) });
    if (!result.ok || !result.headers.get('content-type')?.startsWith('text/plain')) {
      return response('Artefact tidak memberikan respons TXT yang dapat ditarik.', 'txt', 502);
    }
    const contents = await result.text();
    if (contents.length > maxFeedBytes) return response('Feed melebihi batas ukuran lab.', 'txt', 502);
    return response(contents, 'txt');
  } catch {
    return response('Firewall tidak dapat menjangkau server Artefact.', 'txt', 502);
  }
}

export async function route(request, context) {
  const { hosted, role, assets, origin, partner } = context;
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === 'GET' && [...routes[role], '/style.css', '/ui.mjs', '/rules.mjs'].includes(path)) {
    const file = routes[role].includes(path) ? 'index.html' : path.slice(1);
    return response(assets[file], file.split('.').at(-1));
  }
  if (path === '/api/config' && request.method === 'GET') return response(JSON.stringify({ hosted, origin, partner }), 'json');
  if (role === 'artefact') return readArtefact(request, url, context);
  if (path === '/api/pull' && request.method === 'GET') return pull(url, context);
  return response('Not found', 'txt', 404);
}
