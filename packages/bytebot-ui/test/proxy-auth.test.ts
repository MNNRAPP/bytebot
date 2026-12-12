/**
 * Spec for the task UI proxy.
 *
 * The catch-all `/api` route and the desktop/task websocket proxies must
 * reject a caller that does not send `Authorization: Bearer <BYTEBOT_AGENT_API_KEY>`
 * before they open a connection or forward a body to the agent or desktop.
 * An accepted caller is forwarded with that same Authorization header,
 * method, path, query, and body.
 */
import assert from 'node:assert/strict';
import { spawn, ChildProcess } from 'node:child_process';
import http from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { NextRequest } from 'next/server';
import { DELETE, GET, POST } from '../src/app/api/[[...path]]/route';

const KEY = 'placeholder-agent-key';
const FILE_TEXT = 'unguarded-task-file-marker';

type Hit = {
  method?: string;
  url?: string;
  authorization?: string;
  body?: string;
  upgrade: boolean;
};

function headerValue(
  value: string | string[] | undefined,
): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

async function listen(server: http.Server): Promise<number> {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('test server did not bind a TCP port');
  }
  return address.port;
}

function startUpstream() {
  const hits: Hit[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      hits.push({
        method: req.method,
        url: req.url,
        authorization: headerValue(req.headers.authorization),
        body: Buffer.concat(chunks).toString(),
        upgrade: false,
      });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ forwarded: true }));
    });
  });
  server.on('upgrade', (req, socket) => {
    hits.push({
      method: req.method,
      url: req.url,
      authorization: headerValue(req.headers.authorization),
      upgrade: true,
    });
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n');
    socket.end();
  });
  return { hits, server };
}

async function callRoute(
  method: 'GET' | 'POST' | 'DELETE',
  path: string[],
  search: string,
  headers: Record<string, string>,
  body?: string,
) {
  const url = `http://127.0.0.1/api/${path.join('/')}${search}`;
  const req = new NextRequest(url, {
    method,
    headers,
    body: method === 'GET' ? undefined : body,
  });
  const params = Promise.resolve({ path });
  if (method === 'GET') {
    return GET(req, { params });
  }
  if (method === 'POST') {
    return POST(req, { params });
  }
  return DELETE(req, { params });
}

test('catch-all route refuses unauthenticated task reads and writes before contacting the agent', async () => {
  const upstream = startUpstream();
  const port = await listen(upstream.server);
  const previous = process.env.BYTEBOT_AGENT_BASE_URL;
  const previousKey = process.env.BYTEBOT_AGENT_API_KEY;
  process.env.BYTEBOT_AGENT_BASE_URL = `http://127.0.0.1:${port}`;
  process.env.BYTEBOT_AGENT_API_KEY = KEY;

  try {
    const failures: string[] = [];
    const check = (label: string, actual: unknown, expected: unknown) => {
      if (actual !== expected) {
        failures.push(`${label}: ${JSON.stringify(actual)} !== ${JSON.stringify(expected)}`);
      }
    };

    const read = await callRoute('GET', ['tasks', 'task-id'], '?page=1', {});
    const readBody = await read.text();
    check('read status', read.status, 401);
    check('read forwarded', readBody.includes('forwarded'), false);
    check('read hits', upstream.hits.length, 0);

    const wrong = await callRoute(
      'GET',
      ['tasks', 'task-id'],
      '',
      { authorization: 'Bearer placeholder-agent-key-wrong' },
    );
    check('wrong status', wrong.status, 401);
    check('wrong hits', upstream.hits.length, 0);

    const cookieOnly = await callRoute(
      'POST',
      ['tasks'],
      '',
      { cookie: 'session=placeholder' },
      JSON.stringify({ description: 'cookie-is-not-a-credential' }),
    );
    check('cookie status', cookieOnly.status, 401);
    check('cookie hits', upstream.hits.length, 0);

    const write = await callRoute(
      'POST',
      ['tasks', 'task-id', 'messages'],
      '',
      { authorization: `Bearer ${KEY}`, 'content-type': 'application/json' },
      JSON.stringify({ message: 'operator message' }),
    );
    const writeBody = await write.text();
    check('write status', write.status, 200);
    check('write body', writeBody.includes('forwarded'), true);
    check('write method', upstream.hits.at(-1)?.method, 'POST');
    check('write url', upstream.hits.at(-1)?.url, '/tasks/task-id/messages');
    check('write authorization', upstream.hits.at(-1)?.authorization, `Bearer ${KEY}`);
    check('write payload', upstream.hits.at(-1)?.body?.includes('operator message'), true);

    const hitsAfterWrite = upstream.hits.length;
    const remove = await callRoute(
      'DELETE',
      ['tasks', 'task-id'],
      '',
      {},
    );
    check('delete status', remove.status, 401);
    check('delete hits', upstream.hits.length, hitsAfterWrite);
    assert.deepEqual(failures, []);
  } finally {
    if (previous === undefined) {
      delete process.env.BYTEBOT_AGENT_BASE_URL;
    } else {
      process.env.BYTEBOT_AGENT_BASE_URL = previous;
    }
    if (previousKey === undefined) {
      delete process.env.BYTEBOT_AGENT_API_KEY;
    } else {
      process.env.BYTEBOT_AGENT_API_KEY = previousKey;
    }
    upstream.server.close();
  }
});

test('server proxies refuse task and desktop sockets until the caller is authenticated', async () => {
  const tasks = startUpstream();
  const desktop = startUpstream();
  const tasksPort = await listen(tasks.server);
  const desktopPort = await listen(desktop.server);
  const uiPort = 18992;

  const child: ChildProcess = spawn(
    process.execPath,
    [
      '--require',
      `${process.cwd()}/test/preload-mock-next.cjs`,
      '--import',
      'tsx',
      'server.ts',
    ],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PORT: String(uiPort),
        HOSTNAME: '127.0.0.1',
        NODE_ENV: 'production',
        BYTEBOT_AGENT_BASE_URL: `http://127.0.0.1:${tasksPort}`,
        BYTEBOT_DESKTOP_VNC_URL: `http://127.0.0.1:${desktopPort}/websockify`,
        BYTEBOT_AGENT_API_KEY: KEY,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );

  let logs = '';
  child.stdout?.on('data', (chunk) => {
    logs += chunk.toString();
  });
  child.stderr?.on('data', (chunk) => {
    logs += chunk.toString();
  });

  try {
    const started = Date.now();
    while (!logs.includes('Ready on') && Date.now() - started < 20000) {
      if (child.exitCode !== null) {
        throw new Error(`ui server exited\n${logs}`);
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    if (!logs.includes('Ready on')) {
      throw new Error(`ui server did not start\n${logs}`);
    }

    const failures: string[] = [];
    const check = (label: string, actual: unknown, expected: unknown) => {
      if (actual !== expected) {
        failures.push(`${label}: ${JSON.stringify(actual)} !== ${JSON.stringify(expected)}`);
      }
    };

    const anonymous = await upgrade(uiPort, '/api/proxy/tasks/?EIO=4&transport=websocket', {});
    check('tasks upgrade', anonymous.upgraded, false);
    check('tasks status', anonymous.status, 401);
    check('tasks hits', tasks.hits.length, 0);

    const wrongSocket = await upgrade(uiPort, '/api/proxy/websockify', {
      authorization: 'Bearer placeholder-agent-key-wrong',
    });
    check('desktop upgrade', wrongSocket.upgraded, false);
    check('desktop status', wrongSocket.status, 401);
    check('desktop hits', desktop.hits.length, 0);

    const anonymousHttp = await fetch(
      `http://127.0.0.1:${uiPort}/api/proxy/tasks/?EIO=4&transport=polling`,
    );
    check('tasks http', anonymousHttp.status, 401);
    check(
      'tasks http hits',
      tasks.hits.filter((hit) => !hit.upgrade).length,
      0,
    );

    const authedTasks = await upgrade(uiPort, '/api/proxy/tasks/?EIO=4&transport=websocket', {
      authorization: `Bearer ${KEY}`,
    });
    check('authed tasks upgrade', authedTasks.upgraded, true);
    check(
      'authed tasks header',
      tasks.hits.find((hit) => hit.upgrade)?.authorization,
      `Bearer ${KEY}`,
    );

    const authedDesktop = await upgrade(uiPort, '/api/proxy/websockify', {
      authorization: `Bearer ${KEY}`,
    });
    check('authed desktop upgrade', authedDesktop.upgraded, true);
    check(
      'authed desktop seen',
      desktop.hits.some((hit) => hit.upgrade),
      true,
    );
    assert.deepEqual(failures, []);
  } finally {
    child.kill('SIGTERM');
    tasks.server.close();
    desktop.server.close();
  }
});

function upgrade(
  port: number,
  path: string,
  headers: Record<string, string>,
): Promise<{ upgraded: boolean; status?: number }> {
  return new Promise((resolve) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path,
      headers: {
        connection: 'Upgrade',
        upgrade: 'websocket',
        'sec-websocket-version': '13',
        'sec-websocket-key': Buffer.from('0123456789abcdef').toString('base64'),
        ...headers,
      },
    });
    req.on('upgrade', (res, socket) => {
      socket.destroy();
      resolve({ upgraded: true, status: res.statusCode });
    });
    req.on('response', (res) => {
      res.resume();
      resolve({ upgraded: false, status: res.statusCode });
    });
    req.on('error', () => resolve({ upgraded: false }));
    req.end();
  });
}
