import { createServer as createHttp } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { route } from './app/service.mjs';

const argument = name => {
  const index = process.argv.indexOf(name);
  return index === -1 ? undefined : process.argv[index + 1];
};

export async function start(role) {
  const artefact = role === 'artefact';
  const port = Number(argument('--port') || process.env.PORT || (artefact ? 8787 : 8788));
  const host = argument('--host') || process.env.LAB_HOST || '127.0.0.1';
  const tls = Boolean(process.env.LAB_TLS_CERT && process.env.LAB_TLS_KEY);
  const scheme = tls ? 'https' : 'http';
  const files = {
    'index.html': artefact ? 'artefact.html' : 'index.html',
    'ui.mjs': artefact ? 'artefact-ui.mjs' : 'ui.mjs',
    'style.css': 'style.css',
    'rules.mjs': 'rules.mjs'
  };
  const assets = Object.fromEntries(await Promise.all(Object.entries(files).map(async ([asset, file]) =>
    [asset, await readFile(new URL('./app/' + file, import.meta.url), 'utf8')])));
  const data = new URL('./.lab-data/', import.meta.url);
  if (artefact) await mkdir(data, { recursive: true });
  const storage = {
    async get(key) {
      try { return await readFile(new URL(key + '.json', data), 'utf8'); }
      catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    },
    async put(key, value) {
      const temporary = new URL(key + '-' + randomUUID() + '.tmp', data);
      await writeFile(temporary, value);
      await rename(temporary, new URL(key + '.json', data));
    }
  };

  async function handler(incoming, outgoing) {
    try {
      const origin = scheme + '://' + incoming.headers.host;
      const method = incoming.method;
      const chunks = [];
      let size = 0;
      if (method === 'POST') {
        for await (const chunk of incoming) {
          size += chunk.length;
          if (size > 128000) {
            outgoing.writeHead(413).end('Payload too large');
            return;
          }
          chunks.push(chunk);
        }
      }
      const request = new Request(new URL(incoming.url, origin), {
        method, headers: incoming.headers, body: method === 'POST' ? Buffer.concat(chunks) : undefined
      });
      const hostname = new URL(origin).hostname;
      const upstream = process.env.LAB_ARTEFACT_ORIGIN || 'http://127.0.0.1:8787';
      const partner = artefact ? (process.env.LAB_FIREWALL_LINK || 'http://' + hostname + ':8788')
        : (process.env.LAB_ARTEFACT_LINK || (process.env.LAB_ARTEFACT_ORIGIN ? upstream : 'http://' + hostname + ':8787'));
      const result = await route(request, { role, hosted: false, assets, storage, origin: process.env.LAB_PUBLIC_ORIGIN || '', upstream, partner });
      outgoing.writeHead(result.status, Object.fromEntries(result.headers)).end(Buffer.from(await result.arrayBuffer()));
    } catch (error) {
      console.error(error.message);
      outgoing.writeHead(500).end('Lab request failed');
    }
  }

  const server = tls ? createHttps({ cert: await readFile(process.env.LAB_TLS_CERT), key: await readFile(process.env.LAB_TLS_KEY) }, handler)
    : createHttp(handler);
  server.listen(port, host, () => console.log((artefact ? 'Artefact' : 'Firewall Simulator') + ' · ' + scheme + '://' + host + ':' + port));
}
