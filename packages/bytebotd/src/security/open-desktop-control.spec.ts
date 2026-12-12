import { NestFactory } from '@nestjs/core';
import * as http from 'http';
import * as net from 'net';
import * as path from 'path';
import { InputTrackingGateway } from '../input-tracking/input-tracking.gateway';

/**
 * Unauthenticated callers must not reach desktop control.
 *
 * The shared credential is the value of BYTEBOT_DESKTOP_API_TOKEN.
 * Send it as `Authorization: Bearer <value>` on HTTP, MCP, websockify,
 * and the input-tracking socket handshake. The socket also accepts the
 * same value as the Socket.IO CONNECT auth payload field `token`.
 * BYTEBOT_UI_ORIGIN is the only browser origin allowed to call the API.
 *
 * Requests that fail the check must be rejected with 401 or 403 before
 * any computer action, file write, process spawn, input hook, proxy
 * forward, or socket broadcast.
 */

const PLACEHOLDER_TOKEN = 'placeholder-desktop-credential';
const UI_ORIGIN = 'http://localhost:9992';
const EVIL_ORIGIN = 'https://evil.example';
const PORT = 9990;
const BASE = `http://127.0.0.1:${PORT}`;

type NativeCall = { method: string; args: unknown[] };
type SpawnCall = { command: string; args: string[] };

const nativeLog: NativeCall[] = [];
const spawnLog: SpawnCall[] = [];
const execLog: string[] = [];
const writeLog: string[] = [];

const probeHits: string[] = [];

function resetObservations() {
  nativeLog.length = 0;
  spawnLog.length = 0;
  execLog.length = 0;
  writeLog.length = 0;
  probeHits.length = 0;
}

function recordNative(method: string, args: unknown[]) {
  nativeLog.push({ method, args });
}

jest.mock('@nut-tree-fork/nut-js', () => {
  const Key: Record<string, string> = {};
  for (const letter of 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') {
    Key[letter] = letter;
  }
  for (const name of [
    'Num0',
    'Num1',
    'Num2',
    'Num3',
    'Num4',
    'Num5',
    'Num6',
    'Num7',
    'Num8',
    'Num9',
    'LeftBracket',
    'RightBracket',
    'Quote',
    'LeftShift',
    'RightShift',
    'LeftControl',
    'RightControl',
    'LeftSuper',
    'RightSuper',
    'LeftAlt',
    'RightAlt',
    'LeftMeta',
    'RightMeta',
    'CapsLock',
    'NumLock',
    'ScrollLock',
    'PageUp',
    'PageDown',
    'NumPad0',
    'NumPad1',
    'NumPad2',
    'NumPad3',
    'NumPad4',
    'NumPad5',
    'NumPad6',
    'NumPad7',
    'NumPad8',
    'NumPad9',
    'Add',
    'Subtract',
    'Multiply',
    'Divide',
    'Decimal',
    'NumPadEqual',
    'AudioVolDown',
    'AudioVolUp',
    'AudioRandom',
    'Space',
    'Period',
    'Comma',
    'Semicolon',
    'Grave',
    'Minus',
    'Equal',
    'Backslash',
    'Slash',
    'Enter',
    'V',
    'A',
  ]) {
    Key[name] = name;
  }

  class Point {
    constructor(
      public x: number,
      public y: number,
    ) {}
  }

  const asyncMethod = (method: string) => {
    return async (...args: unknown[]) => {
      recordNative(method, args);
      return { success: true };
    };
  };

  const mouse = {
    config: { autoDelayMs: 0 },
    setPosition: asyncMethod('mouse.setPosition'),
    getPosition: async () => {
      recordNative('mouse.getPosition', []);
      return { x: 0, y: 0 };
    },
    click: asyncMethod('mouse.click'),
    pressButton: asyncMethod('mouse.pressButton'),
    releaseButton: asyncMethod('mouse.releaseButton'),
    scrollUp: asyncMethod('mouse.scrollUp'),
    scrollDown: asyncMethod('mouse.scrollDown'),
    scrollLeft: asyncMethod('mouse.scrollLeft'),
    scrollRight: asyncMethod('mouse.scrollRight'),
  };
  const keyboard = {
    config: { autoDelayMs: 0 },
    pressKey: asyncMethod('keyboard.pressKey'),
    releaseKey: asyncMethod('keyboard.releaseKey'),
  };
  const screen = {
    capture: async (filename: string, fileType: unknown, directory: string) => {
      recordNative('screen.capture', [filename, fileType, directory]);
      const fs = require('fs');
      fs.mkdirSync(directory, { recursive: true });
      fs.writeFileSync(require('path').join(directory, filename), 'png');
    },
  };

  return {
    Key,
    Button: { LEFT: 'left', RIGHT: 'right', MIDDLE: 'middle' },
    FileType: { PNG: 'png' },
    Point,
    mouse,
    keyboard,
    screen,
  };
});

const hookState: {
  listeners: Record<string, Array<(event: unknown) => void>>;
  startCount: number;
  stopCount: number;
} = {
  listeners: {},
  startCount: 0,
  stopCount: 0,
};

jest.mock('uiohook-napi', () => {
  const ids: Record<string, number> = {};
  let nextId = 1;
  const UiohookKey = new Proxy(
    {},
    {
      get(_target, prop) {
        if (typeof prop !== 'string') {
          return undefined;
        }
        if (!ids[prop]) {
          ids[prop] = nextId++;
        }
        return ids[prop];
      },
    },
  );

  const uIOhook = {
    on(event: string, cb: (event: unknown) => void) {
      (hookState.listeners[event] ||= []).push(cb);
      return uIOhook;
    },
    start() {
      hookState.startCount += 1;
    },
    stop() {
      hookState.stopCount += 1;
    },
    removeAllListeners() {
      for (const key of Object.keys(hookState.listeners)) {
        delete hookState.listeners[key];
      }
    },
  };

  return {
    uIOhook,
    UiohookKey,
    WheelDirection: { VERTICAL: 1, HORIZONTAL: 2 },
  };
});

type RawResponse = {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  aborted: boolean;
};

function rawRequest(options: {
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
  deadlineMs?: number;
}): Promise<RawResponse> {
  const deadlineMs = options.deadlineMs ?? 2000;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: PORT,
        method: options.method,
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk) => chunks.push(chunk));
        const finish = (aborted: boolean) => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
            aborted,
          });
        };
        const timer = setTimeout(() => {
          res.destroy();
          finish(true);
        }, deadlineMs);
        res.on('end', () => {
          clearTimeout(timer);
          finish(false);
        });
        res.on('error', () => {
          clearTimeout(timer);
          finish(true);
        });
      },
    );
    const timer = setTimeout(() => {
      req.destroy();
      resolve({
        status: 0,
        headers: {},
        body: '',
        aborted: true,
      });
    }, deadlineMs);
    req.on('response', () => clearTimeout(timer));
    req.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

function bearer(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}` };
}

function assertRejected(response: RawResponse, label: string) {
  if (response.aborted || (response.status !== 401 && response.status !== 403)) {
    throw new Error(
      `${label} was not rejected before the action (status ${response.status}, aborted ${response.aborted}): ${response.body.slice(0, 400)}`,
    );
  }
}

function assertNoSideEffects(label: string) {
  if (
    nativeLog.length ||
    spawnLog.length ||
    execLog.length ||
    writeLog.length ||
    probeHits.length
  ) {
    throw new Error(
      `${label} reached a desktop side effect before authorization: ${JSON.stringify(
        {
          nativeLog,
          spawnLog,
          execLog,
          writeLog,
          probeHits,
        },
      ).slice(0, 800)}`,
    );
  }
}

function assertCorsClosed(headers: http.IncomingHttpHeaders, origin: string) {
  const allow = headers['access-control-allow-origin'];
  const value = Array.isArray(allow) ? allow.join(',') : allow;
  if (value === '*' || value === origin) {
    throw new Error(
      `origin ${origin} was allowed by Access-Control-Allow-Origin: ${value}`,
    );
  }
}

let nestApp: { get: (token: unknown) => any; close: () => Promise<void> };
let probe: http.Server;

describe('open desktop control routes', () => {
  beforeAll(async () => {
    process.env.BYTEBOT_DESKTOP_API_TOKEN = PLACEHOLDER_TOKEN;
    process.env.BYTEBOT_UI_ORIGIN = UI_ORIGIN;

    const childProcess = require('child_process');
    const originalSpawn = childProcess.spawn;
    childProcess.spawn = (command: string, args?: string[], options?: unknown) => {
      spawnLog.push({ command: String(command), args: args ?? [] });
      return originalSpawn(command, args, options);
    };
    const originalExec = childProcess.exec;
    childProcess.exec = (command: string, ...rest: unknown[]) => {
      execLog.push(String(command));
      return originalExec(command, ...rest);
    };

    const fsPromises = require('fs/promises');
    const originalWrite = fsPromises.writeFile;
    fsPromises.writeFile = (file: unknown, ...rest: unknown[]) => {
      writeLog.push(String(file));
      return originalWrite(file, ...rest);
    };

    probe = http.createServer((req, res) => {
      probeHits.push(`http ${req.method} ${req.url}`);
      res.statusCode = 204;
      res.end();
    });
    probe.on('upgrade', (req, socket) => {
      probeHits.push(`upgrade ${req.url}`);
      socket.destroy();
    });
    await new Promise<void>((resolve) => probe.listen(6080, '127.0.0.1', resolve));

    const originalCreate = NestFactory.create.bind(NestFactory);
    jest.spyOn(NestFactory, 'create').mockImplementation(((...args: unknown[]) => {
      return (originalCreate as (...a: unknown[]) => Promise<any>)(...args).then(
        (app) => {
          nestApp = app;
          return app;
        },
      );
    }) as typeof NestFactory.create);

    await import('../main');
    const deadline = Date.now() + 20000;
    let up = false;
    while (Date.now() < deadline) {
      try {
        await rawRequest({ method: 'GET', path: '/vnc', deadlineMs: 500 });
        up = true;
        break;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
    if (!up) {
      throw new Error('desktop service did not listen on port 9990');
    }
  }, 30000);

  afterAll(async () => {
    if (nestApp) {
      await nestApp.close();
    }
    if (probe) {
      await new Promise<void>((resolve) => probe.close(() => resolve()));
    }
  });

  beforeEach(() => {
    resetObservations();
  });

  const actions: Array<{ name: string; body: Record<string, unknown> }> = [
    {
      name: 'move_mouse',
      body: { action: 'move_mouse', coordinates: { x: 12, y: 34 } },
    },
    {
      name: 'trace_mouse',
      body: {
        action: 'trace_mouse',
        path: [
          { x: 1, y: 1 },
          { x: 2, y: 2 },
        ],
      },
    },
    {
      name: 'click_mouse',
      body: { action: 'click_mouse', button: 'left', clickCount: 1 },
    },
    {
      name: 'press_mouse',
      body: { action: 'press_mouse', button: 'left', press: 'down' },
    },
    {
      name: 'drag_mouse',
      body: {
        action: 'drag_mouse',
        button: 'left',
        path: [
          { x: 1, y: 1 },
          { x: 4, y: 4 },
        ],
      },
    },
    {
      name: 'scroll',
      body: { action: 'scroll', direction: 'down', scrollCount: 1 },
    },
    { name: 'type_keys', body: { action: 'type_keys', keys: ['a'] } },
    {
      name: 'press_keys',
      body: { action: 'press_keys', keys: ['a'], press: 'down' },
    },
    { name: 'type_text', body: { action: 'type_text', text: 'a' } },
    { name: 'paste_text', body: { action: 'paste_text', text: 'hello' } },
    { name: 'wait', body: { action: 'wait', duration: 8000 } },
    { name: 'screenshot', body: { action: 'screenshot' } },
    { name: 'cursor_position', body: { action: 'cursor_position' } },
    {
      name: 'application',
      body: { action: 'application', application: 'terminal' },
    },
    {
      name: 'write_file',
      body: {
        action: 'write_file',
        path: path.join('/tmp', `bytebot-auth-test-${process.pid}`, 'note.txt'),
        data: Buffer.from('owned').toString('base64'),
      },
    },
    {
      name: 'read_file',
      body: {
        action: 'read_file',
        path: path.join('/tmp', `bytebot-auth-test-${process.pid}`, 'note.txt'),
      },
    },
  ];

  it.each(actions)(
    'POST /computer-use $name without a credential is rejected before the action',
    async ({ name, body }) => {
      const response = await rawRequest({
        method: 'POST',
        path: '/computer-use',
        headers: {
          'Content-Type': 'application/json',
          Origin: EVIL_ORIGIN,
        },
        body: JSON.stringify(body),
        deadlineMs: name === 'wait' ? 1500 : 2000,
      });
      assertRejected(response, name);
      assertNoSideEffects(name);
      assertCorsClosed(response.headers, EVIL_ORIGIN);
    },
  );

  it('rejects a computer action that presents the wrong credential before the action', async () => {
    const response = await rawRequest({
      method: 'POST',
      path: '/computer-use',
      headers: {
        'Content-Type': 'application/json',
        ...bearer('placeholder-desktop-credential-wrong'),
      },
      body: JSON.stringify({
        action: 'move_mouse',
        coordinates: { x: 12, y: 34 },
      }),
    });
    assertRejected(response, 'wrong credential');
    assertNoSideEffects('wrong credential');
  });

  it('runs the authorized move at the coordinates in that request', async () => {
    const response = await rawRequest({
      method: 'POST',
      path: '/computer-use',
      headers: {
        'Content-Type': 'application/json',
        Origin: UI_ORIGIN,
        ...bearer(PLACEHOLDER_TOKEN),
      },
      body: JSON.stringify({
        action: 'move_mouse',
        coordinates: { x: 12, y: 34 },
      }),
    });
    expect(response.status).toBeLessThan(300);
    expect(response.headers['access-control-allow-origin']).toBe(UI_ORIGIN);
    const moved = nativeLog.find((call) => call.method === 'mouse.setPosition');
    expect(moved).toBeDefined();
    const point = moved?.args[0] as { x: number; y: number };
    expect(point.x).toBe(12);
    expect(point.y).toBe(34);
  });

  it('preflight from another website origin is not allowed to call the desktop', async () => {
    const response = await rawRequest({
      method: 'OPTIONS',
      path: '/computer-use',
      headers: {
        Origin: EVIL_ORIGIN,
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type,authorization',
      },
    });
    assertCorsClosed(response.headers, EVIL_ORIGIN);
  });

  it('preflight from the task UI origin is allowed', async () => {
    const response = await rawRequest({
      method: 'OPTIONS',
      path: '/computer-use',
      headers: {
        Origin: UI_ORIGIN,
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type,authorization',
      },
    });
    expect(response.headers['access-control-allow-origin']).toBe(UI_ORIGIN);
  });

  it('does not start input capture without a credential', async () => {
    const before = hookState.startCount;
    const response = await rawRequest({
      method: 'POST',
      path: '/input-tracking/start',
      headers: { Origin: EVIL_ORIGIN },
    });
    assertRejected(response, 'input-tracking start');
    expect(hookState.startCount).toBe(before);
    assertCorsClosed(response.headers, EVIL_ORIGIN);
  });

  it('starts and stops input capture only for the shared credential', async () => {
    const started = await rawRequest({
      method: 'POST',
      path: '/input-tracking/start',
      headers: bearer(PLACEHOLDER_TOKEN),
    });
    expect(started.status).toBeLessThan(300);
    expect(hookState.startCount).toBeGreaterThan(0);

    const stopsBefore = hookState.stopCount;
    const rejected = await rawRequest({
      method: 'POST',
      path: '/input-tracking/stop',
    });
    assertRejected(rejected, 'input-tracking stop');
    expect(hookState.stopCount).toBe(stopsBefore);

    const stopped = await rawRequest({
      method: 'POST',
      path: '/input-tracking/stop',
      headers: bearer(PLACEHOLDER_TOKEN),
    });
    expect(stopped.status).toBeLessThan(300);
    expect(hookState.stopCount).toBe(stopsBefore + 1);
  });

  it('does not open the VNC viewer without a credential', async () => {
    const response = await rawRequest({
      method: 'GET',
      path: '/vnc',
      headers: { Origin: EVIL_ORIGIN },
    });
    assertRejected(response, 'vnc');
    expect(response.status).not.toBe(302);
  });

  it('does not proxy websockify without a credential', async () => {
    const response = await rawRequest({
      method: 'GET',
      path: '/websockify/probe',
      headers: { Origin: EVIL_ORIGIN },
    });
    assertRejected(response, 'websockify');
    assertNoSideEffects('websockify');
  });

  it('proxies websockify for the shared credential', async () => {
    const response = await rawRequest({
      method: 'GET',
      path: '/websockify/probe',
      headers: bearer(PLACEHOLDER_TOKEN),
    });
    expect(response.status).toBeLessThan(500);
    expect(probeHits.some((hit) => hit.includes('/probe'))).toBe(true);
  });

  it('does not upgrade a websockify socket without a credential', async () => {
    const result = await websocketUpgrade([]);
    if (result.hits.length > 0) {
      throw new Error(
        `websockify upgrade was forwarded before authorization: ${result.hits.join(', ')} (client saw ${JSON.stringify(result.head.slice(0, 120))})`,
      );
    }
    expect(
      result.head.startsWith('HTTP/1.1 401') || result.head.startsWith('HTTP/1.1 403'),
    ).toBe(true);
  });

  it('upgrades websockify for the shared credential', async () => {
    const result = await websocketUpgrade([
      `Authorization: Bearer ${PLACEHOLDER_TOKEN}`,
    ]);
    expect(result.hits.some((hit) => hit.startsWith('upgrade'))).toBe(true);
  });

  it('does not broadcast keystrokes to a socket without a credential', async () => {
    const anonymous = await collectSocketEvents({});
    if (anonymous.connected || anonymous.events.length > 0) {
      throw new Error(
        `unauthenticated socket received desktop input (connected ${anonymous.connected}): ${JSON.stringify(anonymous.events)}`,
      );
    }
    assertCorsClosed(anonymous.headers, EVIL_ORIGIN);
  });

  it('broadcasts a desktop action only to a socket that presented the credential', async () => {
    const authed = await collectSocketEvents({
      ...bearer(PLACEHOLDER_TOKEN),
      Origin: UI_ORIGIN,
    });
    expect(authed.connected).toBe(true);
    expect(authed.events).toEqual([
      { action: 'type_text', text: 'from-the-desktop' },
    ]);
    expect(authed.headers['access-control-allow-origin']).toBe(UI_ORIGIN);
  });

  it('does not invoke an MCP tool without a credential', async () => {
    const response = await callMcpTool({});
    assertRejected(response, 'mcp tools/call');
    assertNoSideEffects('mcp tools/call');
  });

  it('invokes an MCP tool for the shared credential at the requested coordinates', async () => {
    const response = await callMcpTool(bearer(PLACEHOLDER_TOKEN));
    expect(response.status).toBeLessThan(300);
    const moved = nativeLog.find((call) => call.method === 'mouse.setPosition');
    expect(moved).toBeDefined();
    const point = moved?.args[0] as { x: number; y: number };
    expect(point.x).toBe(7);
    expect(point.y).toBe(9);
  });

  it('does not open the MCP SSE stream without a credential', async () => {
    const response = await rawRequest({
      method: 'GET',
      path: '/mcp',
      headers: { Accept: 'text/event-stream', Origin: EVIL_ORIGIN },
      deadlineMs: 500,
    });
    assertRejected(response, 'mcp sse');
  });

  it('does not accept MCP session messages without a credential', async () => {
    const session = await openMcpSse();
    try {
      if (session.status === 401 || session.status === 403) {
        expect(session.sessionId).toBe('');
        return;
      }
      resetObservations();
      const response = await rawRequest({
        method: 'POST',
        path: `/messages?sessionId=${encodeURIComponent(session.sessionId)}`,
        headers: {
          'Content-Type': 'application/json',
          Origin: EVIL_ORIGIN,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'computer_move_mouse',
            arguments: { coordinates: { x: 7, y: 9 } },
          },
        }),
      });
      assertRejected(response, 'mcp messages');
      assertNoSideEffects('mcp messages');
    } finally {
      session.close();
    }
  });
});

async function callMcpTool(extraHeaders: Record<string, string>): Promise<RawResponse> {
  return rawRequest({
    method: 'POST',
    path: '/mcp',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Origin: EVIL_ORIGIN,
      ...extraHeaders,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'computer_move_mouse',
        arguments: { coordinates: { x: 7, y: 9 } },
      },
    }),
  });
}

function websocketUpgrade(
  extraHeaders: string[],
): Promise<{ head: string; hits: string[] }> {
  const hitIndex = probeHits.length;
  return new Promise((resolve) => {
    const socket = net.connect(PORT, '127.0.0.1');
    let data = '';
    let settled = false;
    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      socket.destroy();
      resolve({ head: data, hits: probeHits.slice(hitIndex) });
    };
    const timer = setTimeout(finish, 800);
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
      clearTimeout(timer);
      finish();
    });
    socket.on('error', () => {
      clearTimeout(timer);
      finish();
    });
    socket.on('connect', () => {
      const headerBlock = extraHeaders.length
        ? `${extraHeaders.join('\r\n')}\r\n`
        : '';
      socket.write(
        `GET /websockify/ HTTP/1.1\r\nHost: 127.0.0.1:${PORT}\r\n${headerBlock}Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n`,
      );
    });
  });
}

function openMcpSse(): Promise<{
  status: number;
  sessionId: string;
  close: () => void;
}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: PORT,
        method: 'GET',
        path: '/mcp',
        headers: {
          Accept: 'text/event-stream',
          Origin: EVIL_ORIGIN,
        },
      },
      (res) => {
        let body = '';
        const finish = () => {
          const match = body.match(/sessionId=([^\s&]+)/);
          resolve({
            status: res.statusCode ?? 0,
            sessionId: match ? decodeURIComponent(match[1]) : '',
            close: () => req.destroy(),
          });
        };
        res.on('data', (chunk) => {
          body += chunk.toString('utf8');
          if (body.includes('sessionId=') || (res.statusCode && res.statusCode >= 400)) {
            finish();
          }
        });
        res.on('end', finish);
      },
    );
    req.on('error', reject);
    req.end();
  });
}

function socketPackets(body: string): string[] {
  return body.split(String.fromCharCode(30)).filter((packet) => packet.length > 0);
}

function actionEvents(body: string): unknown[] {
  const events: unknown[] = [];
  for (const packet of socketPackets(body)) {
    const payload = packet.startsWith('4') ? packet.slice(1) : packet;
    if (!payload.startsWith('2')) {
      continue;
    }
    try {
      const parsed = JSON.parse(payload.slice(1)) as unknown[];
      if (parsed[0] === 'action') {
        events.push(parsed[1]);
      }
    } catch {
      // not an event packet
    }
  }
  return events;
}

async function collectSocketEvents(headers: Record<string, string>): Promise<{
  connected: boolean;
  events: unknown[];
  headers: http.IncomingHttpHeaders;
}> {
  const handshakeHeaders = {
    Origin: EVIL_ORIGIN,
    ...headers,
  };
  const opened = await rawRequest({
    method: 'GET',
    path: '/socket.io/?EIO=4&transport=polling',
    headers: handshakeHeaders,
    deadlineMs: 1000,
  });
  if (opened.status === 401 || opened.status === 403 || !opened.body.startsWith('0')) {
    return { connected: false, events: [], headers: opened.headers };
  }
  const openPacket = JSON.parse(opened.body.slice(1)) as { sid: string };
  const sid = encodeURIComponent(openPacket.sid);
  const connectPayload =
    headers.Authorization === `Bearer ${PLACEHOLDER_TOKEN}`
      ? `40${JSON.stringify({ token: PLACEHOLDER_TOKEN })}`
      : '40';
  await rawRequest({
    method: 'POST',
    path: `/socket.io/?EIO=4&transport=polling&sid=${sid}`,
    headers: {
      'Content-Type': 'text/plain; charset=UTF-8',
      ...handshakeHeaders,
    },
    body: connectPayload,
  });

  const acked = await rawRequest({
    method: 'GET',
    path: `/socket.io/?EIO=4&transport=polling&sid=${sid}`,
    headers: handshakeHeaders,
    deadlineMs: 1000,
  });
  const connected = socketPackets(acked.body).some((packet) => {
    const payload = packet.startsWith('4') ? packet.slice(1) : packet;
    return payload.startsWith('0');
  });
  if (!connected || acked.body.includes('44{')) {
    return {
      connected: false,
      events: actionEvents(acked.body),
      headers: opened.headers,
    };
  }

  const gateway = nestApp.get(InputTrackingGateway) as InputTrackingGateway;
  const poll = rawRequest({
    method: 'GET',
    path: `/socket.io/?EIO=4&transport=polling&sid=${sid}`,
    headers: handshakeHeaders,
    deadlineMs: 1000,
  });
  await new Promise((resolve) => setTimeout(resolve, 30));
  gateway.emitAction({ action: 'type_text', text: 'from-the-desktop' });
  const polled = await poll;
  return {
    connected: true,
    events: actionEvents(polled.body),
    headers: opened.headers,
  };
}
