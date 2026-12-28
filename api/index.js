import { Readable } from 'node:stream';
import worker from '../dist/server/index.js';
import { connect } from '../serverless/turso-db.mjs';
import { blobBucket } from '../serverless/blob-bucket.mjs';
import { createAdminHandler } from '../serverless/auth.mjs';

const hopByHop = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length']);

export default async function handler(req, res) {
  try {
    const protocol = req.headers['x-forwarded-proto'] || 'https';
    const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost';
    const origin = `${protocol}://${host}`;

    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
      if (value === undefined || key === 'oai-authenticated-user-id' || hopByHop.has(key)) continue;
      headers.set(key, Array.isArray(value) ? value.join(', ') : value);
    }

    const options = { method: req.method, headers };
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      options.body = Readable.toWeb(req);
      options.duplex = 'half';
    }
    const request = new Request(origin + req.url, options);
    const pathname = new URL(request.url).pathname;

    const turso = connect(process.env);
    const bucket = blobBucket(process.env);
    const site = { DB: turso?.DB ?? null, BUCKET: bucket };
    const response = pathname === '/admin' || pathname.startsWith('/admin/') ?
      await createAdminHandler({ worker, turso, bucket })(request) :
      await worker.fetch(request, site);

    res.statusCode = response.status;
    const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
    for (const [key, value] of response.headers) {
      if (key.toLowerCase() === 'set-cookie') continue;
      res.appendHeader(key, value);
    }
    for (const value of setCookies) res.appendHeader('Set-Cookie', value);

    if (response.body) {
      res.end(Buffer.from(await response.arrayBuffer()));
    } else {
      res.end();
    }
  } catch {
    console.error('ASL_REQUEST_FAILED');
    if (!res.headersSent) res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end('Temporarily unavailable');
  }
}
