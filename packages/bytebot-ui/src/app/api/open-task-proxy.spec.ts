/**
 * Spec for the web UI API proxy.
 *
 * These tests fail while the proxy forwards an unauthenticated caller to the
 * task service. They pass once every exported method rejects that caller
 * before the task service is contacted.
 */
import { createServer, Server } from 'http';
import type { AddressInfo } from 'net';
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

const ATTACKER_ORIGIN = 'https://attacker.example';
const PLACEHOLDER_AUTHORIZATION = 'Bearer placeholder-not-a-credential';
const PLACEHOLDER_COOKIE = 'session=placeholder-not-a-credential';

const forwarded: string[] = [];
let upstream: Server;
let handlers: Record<string, (req: Request, ctx: { params: Promise<{ path?: string[] }> }) => Promise<Response>>;

before(async () => {
  upstream = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      forwarded.push(
        `${req.method} ${req.url} ${Buffer.concat(chunks).toString('utf8')}`,
      );
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ accepted: true }));
    });
  });
  await new Promise<void>((resolve) =>
    upstream.listen(0, '127.0.0.1', () => resolve()),
  );
  const address = upstream.address() as AddressInfo;
  process.env.BYTEBOT_AGENT_BASE_URL = `http://127.0.0.1:${address.port}`;
  handlers = await import('./[[...path]]/route');
});

after(async () => {
  await new Promise<void>((resolve) => upstream.close(() => resolve()));
});

const calls: Array<{
  method: string;
  path: string[];
  search?: string;
  body?: string;
}> = [
  { method: 'POST', path: ['tasks'], body: JSON.stringify({ description: 'run on the desktop' }) },
  { method: 'GET', path: ['tasks'], search: '?page=1&limit=10' },
  { method: 'GET', path: ['tasks', 'task-private'] },
  { method: 'GET', path: ['tasks', 'task-private', 'messages'] },
  { method: 'GET', path: ['tasks', 'task-private', 'messages', 'raw'] },
  { method: 'GET', path: ['tasks', 'task-private', 'messages', 'processed'] },
  {
    method: 'POST',
    path: ['tasks', 'task-private', 'messages'],
    body: JSON.stringify({ message: 'continue' }),
  },
  { method: 'POST', path: ['tasks', 'task-private', 'takeover'] },
  { method: 'POST', path: ['tasks', 'task-private', 'resume'] },
  { method: 'POST', path: ['tasks', 'task-private', 'cancel'] },
  { method: 'DELETE', path: ['tasks', 'task-private'] },
  { method: 'PUT', path: ['tasks', 'task-private'], body: JSON.stringify({ description: 'changed' }) },
  { method: 'PATCH', path: ['tasks', 'task-private'], body: JSON.stringify({ description: 'changed' }) },
  { method: 'OPTIONS', path: ['tasks'] },
  { method: 'HEAD', path: ['tasks'] },
  { method: 'GET', path: [] },
];

const headerSets: Array<Record<string, string>> = [
  {},
  {
    authorization: PLACEHOLDER_AUTHORIZATION,
    cookie: PLACEHOLDER_COOKIE,
  },
];

test('UI API proxy rejects unauthenticated task calls before forwarding them', async () => {
  const { NextRequest } = await import('next/server');
  const failures: string[] = [];

  for (const headers of headerSets) {
    for (const call of calls) {
      forwarded.length = 0;
      const url = `http://127.0.0.1:9992/api/${call.path.join('/')}${call.search ?? ''}`;
      const request = new NextRequest(url, {
        method: call.method,
        headers: {
          'content-type': 'application/json',
          origin: ATTACKER_ORIGIN,
          ...headers,
        },
        body: call.body,
      });
      const response = await handlers[call.method](request, {
        params: Promise.resolve({ path: call.path }),
      });
      const responseText = await response.text();
      if (response.status !== 401 && response.status !== 403) {
        failures.push(
          `${call.method} /api/${call.path.join('/')} status=${response.status} body=${responseText.slice(0, 120)}`,
        );
      }
      if (forwarded.length !== 0) {
        failures.push(
          `${call.method} /api/${call.path.join('/')} forwarded ${forwarded.length} request(s): ${forwarded[0]}`,
        );
      }
    }
  }

  assert.deepEqual(failures, []);
});
