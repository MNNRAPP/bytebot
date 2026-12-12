/**
 * Spec for task-API authentication.
 *
 * Callers must send `Authorization: Bearer <BYTEBOT_AGENT_API_KEY>`.
 * Socket.IO clients must send that same value as `auth.token`.
 * CORS may allow only `BYTEBOT_UI_ORIGIN`.
 * A missing or wrong credential is rejected with 401 before any task,
 * message, or file is created, read, or deleted.
 */
import { spawn, ChildProcess } from 'child_process';
import { io, Socket } from 'socket.io-client';

const KEY = 'placeholder-agent-key';
const UI_ORIGIN = 'http://127.0.0.1:19992';
const PORT = 18191;
const BASE = `http://127.0.0.1:${PORT}`;
const DATABASE_URL =
  process.env.DATABASE_URL ??
  'postgresql://bytebot_test@127.0.0.1:5432/bytebot_auth_test';
const FILE_TEXT = 'unguarded-task-file-marker';
const FILE_B64 = Buffer.from(FILE_TEXT).toString('base64');
const MODEL = {
  provider: 'anthropic',
  name: 'claude-test',
  title: 'Claude Test',
};

type Creds = 'none' | 'wrong' | 'right';

function authHeaders(mode: Creds): Record<string, string> {
  if (mode === 'right') {
    return { authorization: `Bearer ${KEY}` };
  }
  if (mode === 'wrong') {
    return { authorization: 'Bearer placeholder-agent-key-wrong' };
  }
  return {};
}

async function request(
  method: string,
  path: string,
  mode: Creds,
  body?: unknown,
  extraHeaders: Record<string, string> = {},
): Promise<{ status: number; text: string; headers: Headers }> {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: {
      'content-type': 'application/json',
      ...authHeaders(mode),
      ...extraHeaders,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, text, headers: res.headers };
}

function taskBody(description: string, withFile = false) {
  return {
    description,
    model: MODEL,
    ...(withFile
      ? {
          files: [
            {
              name: 'note.txt',
              base64: FILE_B64,
              type: 'text/plain',
              size: FILE_TEXT.length,
            },
          ],
        }
      : {}),
  };
}

describe('task API authentication', () => {
  let child: ChildProcess;
  let logs = '';

  beforeAll(async () => {
    child = spawn(
      process.execPath,
      ['-r', 'ts-node/register', '-r', 'tsconfig-paths/register', 'src/main.ts'],
      {
        cwd: process.cwd(),
        env: {
          ...process.env,
          DATABASE_URL,
          PORT: String(PORT),
          BYTEBOT_AGENT_API_KEY: KEY,
          BYTEBOT_UI_ORIGIN: UI_ORIGIN,
          BYTEBOT_DESKTOP_BASE_URL: 'http://127.0.0.1:9',
          TS_NODE_TRANSPILE_ONLY: '1',
          ANTHROPIC_API_KEY: '',
          OPENAI_API_KEY: '',
          GEMINI_API_KEY: '',
          BYTEBOT_LLM_PROXY_URL: '',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    child.stdout?.on('data', (chunk) => {
      logs = (logs + chunk.toString()).slice(-30000);
    });
    child.stderr?.on('data', (chunk) => {
      logs = (logs + chunk.toString()).slice(-30000);
    });

    const started = Date.now();
    while (Date.now() - started < 60000) {
      if (logs.includes('successfully started')) {
        return;
      }
      if (child.exitCode !== null) {
        throw new Error(`agent exited early\n${logs}`);
      }
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    throw new Error(`agent did not start\n${logs}`);
  });

  afterAll(async () => {
    if (!child || child.killed) {
      return;
    }
    child.kill('SIGTERM');
    await new Promise((resolve) => setTimeout(resolve, 500));
    if (child.exitCode === null) {
      child.kill('SIGKILL');
    }
  });

  async function createTask(description: string, withFile = false) {
    const res = await request(
      'POST',
      '/tasks',
      'right',
      taskBody(description, withFile),
    );
    expect(res.status).toBe(201);
    return JSON.parse(res.text) as { id: string; description: string };
  }

  it('rejects a cross-origin browser and allows only the configured UI origin', async () => {
    const evil = await request('GET', '/tasks', 'none', undefined, {
      origin: 'https://evil.example',
    });
    expect(evil.headers.get('access-control-allow-origin')).not.toBe('*');
    expect(evil.headers.get('access-control-allow-origin')).not.toBe(
      'https://evil.example',
    );

    const preflight = await request('OPTIONS', '/tasks', 'none', undefined, {
      origin: 'https://evil.example',
      'access-control-request-method': 'POST',
    });
    expect(preflight.headers.get('access-control-allow-origin')).not.toBe('*');
    expect(preflight.headers.get('access-control-allow-origin')).not.toBe(
      'https://evil.example',
    );

    const ui = await request('GET', '/tasks', 'right', undefined, {
      origin: UI_ORIGIN,
    });
    expect(ui.status).toBe(200);
    expect(ui.headers.get('access-control-allow-origin')).toBe(UI_ORIGIN);
  });

  it.each(['none', 'wrong'] as Creds[])(
    'does not create a task for a %s credential',
    async (mode) => {
      const marker = `unauth-create-${mode}-${Date.now()}`;
      const res = await request('POST', '/tasks', mode, taskBody(marker, true));
      expect(res.status).toBe(401);
      expect(res.text).not.toContain(marker);
      expect(res.text).not.toContain(FILE_B64);

      const list = await request('GET', '/tasks?page=1&limit=100', 'right');
      expect(list.status).toBe(200);
      expect(list.text).not.toContain(marker);
    },
  );

  it.each(['none', 'wrong'] as Creds[])(
    'does not read tasks, messages, or file bytes for a %s credential',
    async (mode) => {
      const created = await createTask(
        `stored-task-${mode}-${Date.now()}`,
        true,
      );
      const paths = [
        `/tasks/${created.id}`,
        `/tasks/${created.id}/messages`,
        `/tasks/${created.id}/messages/raw`,
        `/tasks/${created.id}/messages/processed`,
        '/tasks',
        '/tasks/models',
      ];
      const results: Array<{
        path: string;
        status: number;
        leakedFile: boolean;
        leakedTask: boolean;
      }> = [];
      for (const path of paths) {
        const res = await request('GET', path, mode);
        results.push({
          path,
          status: res.status,
          leakedFile: res.text.includes(FILE_B64),
          leakedTask: res.text.includes(created.id),
        });
      }
      expect(results).toEqual(
        paths.map((path) => ({
          path,
          status: 401,
          leakedFile: false,
          leakedTask: false,
        })),
      );
    },
  );

  it.each(['none', 'wrong'] as Creds[])(
    'does not add, take over, resume, cancel, or delete for a %s credential',
    async (mode) => {
      const created = await createTask(`mutate-${mode}-${Date.now()}`);
      const message = `injected-${mode}-${Date.now()}`;

      const add = await request(
        'POST',
        `/tasks/${created.id}/messages`,
        mode,
        { message },
      );
      const takeover = await request(
        'POST',
        `/tasks/${created.id}/takeover`,
        mode,
      );
      const resume = await request('POST', `/tasks/${created.id}/resume`, mode);
      const cancel = await request('POST', `/tasks/${created.id}/cancel`, mode);
      const deleted = await request('DELETE', `/tasks/${created.id}`, mode);
      expect({
        add: add.status,
        takeover: takeover.status,
        resume: resume.status,
        cancel: cancel.status,
        delete: deleted.status,
        injected: add.text.includes(message),
      }).toEqual({
        add: 401,
        takeover: 401,
        resume: 401,
        cancel: 401,
        delete: 401,
        injected: false,
      });

      const after = await request('GET', `/tasks/${created.id}`, 'right');
      expect(after.status).toBe(200);
      const task = JSON.parse(after.text) as {
        id: string;
        control: string;
        status: string;
      };
      expect(task.id).toBe(created.id);
      expect(task.control).toBe('ASSISTANT');
      expect(task.status).not.toBe('CANCELLED');

      const messages = await request(
        'GET',
        `/tasks/${created.id}/messages`,
        'right',
      );
      expect(messages.status).toBe(200);
      expect(messages.text).not.toContain(message);
    },
  );

  it('allows the configured key to create a task and read its file bytes back', async () => {
    const created = await createTask(`authed-${Date.now()}`, true);
    const res = await request('GET', `/tasks/${created.id}`, 'right');
    expect(res.status).toBe(200);
    expect(res.text).toContain(FILE_B64);
  });

  it.each(['none', 'wrong'] as Creds[])(
    'does not keep a socket open or deliver task events for a %s credential',
    async (mode) => {
      const token = mode === 'wrong' ? 'placeholder-agent-key-wrong' : '';
      const events: string[] = [];
      const socket: Socket = io(BASE, {
        reconnection: false,
        timeout: 2000,
        transports: ['websocket'],
        auth: { token },
        extraHeaders: { origin: 'https://evil.example' },
      });
      socket.on('task_created', () => events.push('task_created'));
      socket.on('task_updated', () => events.push('task_updated'));
      socket.on('new_message', () => events.push('new_message'));
      socket.on('task_deleted', () => events.push('task_deleted'));

      const outcome = await new Promise<string>((resolve) => {
        socket.on('connect', () => resolve('connected'));
        socket.on('connect_error', () => resolve('rejected'));
        setTimeout(
          () => resolve(socket.connected ? 'connected' : 'closed'),
          2500,
        );
      });

      await request('POST', '/tasks', 'right', taskBody(`ws-${mode}-${Date.now()}`));
      await new Promise((resolve) => setTimeout(resolve, 400));
      socket.close();

      expect({ connected: outcome === 'connected', events }).toEqual({
        connected: false,
        events: [],
      });
    },
  );

  it('delivers task events to a socket that presents the configured key', async () => {
    const events: string[] = [];
    const socket: Socket = io(BASE, {
      reconnection: false,
      timeout: 4000,
      transports: ['websocket'],
      auth: { token: KEY },
    });
    const connected = await new Promise<boolean>((resolve) => {
      socket.on('connect', () => resolve(true));
      socket.on('connect_error', () => resolve(false));
      setTimeout(() => resolve(socket.connected), 4000);
    });
    expect(connected).toBe(true);
    socket.on('task_created', () => events.push('task_created'));
    await request(
      'POST',
      '/tasks',
      'right',
      taskBody(`ws-authed-${Date.now()}`),
    );
    const started = Date.now();
    while (events.length === 0 && Date.now() - started < 3000) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    socket.close();
    expect(events).toContain('task_created');
  });
});
