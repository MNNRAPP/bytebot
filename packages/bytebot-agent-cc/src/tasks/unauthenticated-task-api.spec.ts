/**
 * Spec for the task HTTP API and its websocket.
 *
 * These tests fail while an unauthenticated caller can create, read, update,
 * or delete tasks (including uploaded file bytes) or can open the task
 * websocket. They pass once every handler rejects that caller before any
 * stored task, message, or file is read or written, and once browser calls
 * from other origins are rejected.
 *
 * The application is started through src/main.ts. Prisma is replaced with an
 * in-memory store that records the writes TasksService performs. The scheduler
 * is not started here, so a created task cannot call a model provider.
 */
import { Server } from 'http';
import type { AddressInfo } from 'net';

const API_PREFIX = '/api';
const PORT = '18772';
const ATTACKER_ORIGIN = 'https://attacker.example';
const PLACEHOLDER_AUTHORIZATION = 'Bearer placeholder-not-a-credential';
const PLACEHOLDER_COOKIE = 'session=placeholder-not-a-credential';
const FILE_SENTINEL = 'file-sentinel-uploaded-bytes';
const TASK_SENTINEL = 'private-task-description';
const MESSAGE_SENTINEL = 'private-message-text';

type Row = Record<string, any>;

interface MockStore {
  tasks: Row[];
  files: Row[];
  messages: Row[];
}

const mockStore: MockStore = (global as { __bytebotMockStore?: MockStore })
  .__bytebotMockStore ?? {
  tasks: [],
  files: [],
  messages: [],
};
(global as { __bytebotMockStore?: MockStore }).__bytebotMockStore = mockStore;

function resetStore() {
  mockStore.tasks.length = 0;
  mockStore.files.length = 0;
  mockStore.messages.length = 0;
}

function matchWhere(row: Row, where?: Row): boolean {
  if (!where) {
    return true;
  }
  for (const [key, expected] of Object.entries(where)) {
    if (
      expected &&
      typeof expected === 'object' &&
      !Array.isArray(expected) &&
      !(expected instanceof Date)
    ) {
      if (Array.isArray(expected.in) && !expected.in.includes(row[key])) {
        return false;
      }
      if ('not' in expected && expected.not === null && row[key] == null) {
        return false;
      }
      continue;
    }
    if (expected === null) {
      if (row[key] != null) {
        return false;
      }
      continue;
    }
    if (row[key] !== expected) {
      return false;
    }
  }
  return true;
}

function pageRows(rows: Row[], args?: Row): Row[] {
  const skip = typeof args?.skip === 'number' ? args.skip : 0;
  const take = typeof args?.take === 'number' ? args.take : undefined;
  const sliced = rows.slice(skip);
  return take === undefined ? sliced : sliced.slice(0, take);
}

jest.mock('@anthropic-ai/claude-code', () => ({
  query: async function* query() {},
}));

jest.mock('../prisma/prisma.service', () => {
  const { randomUUID } = require('crypto');
  const store = (global as unknown as { __bytebotMockStore: MockStore })
    .__bytebotMockStore;

  class PrismaService {
    async onModuleInit() {}
    async $connect() {}
    $transaction(fn: (client: PrismaService) => Promise<unknown>) {
      return fn(this);
    }
    task = {
      async create({ data }: { data: Row }) {
        const task = {
          id: data.id || randomUUID(),
          description: data.description,
          type: data.type,
          priority: data.priority,
          status: data.status,
          createdBy: data.createdBy,
          model: data.model ?? null,
          scheduledFor: data.scheduledFor ?? null,
          control: data.control ?? 'ASSISTANT',
          createdAt: new Date(),
          updatedAt: new Date(),
          queuedAt: data.queuedAt ?? null,
          executedAt: null,
          completedAt: null,
          error: null,
          result: null,
        };
        store.tasks.push(task);
        return task;
      },
      async findMany(args?: Row) {
        return pageRows(
          store.tasks.filter((task) => matchWhere(task, args?.where)),
          args,
        );
      },
      async count(args?: Row) {
        return store.tasks.filter((task) => matchWhere(task, args?.where)).length;
      },
      async findFirst(args?: Row) {
        const task = store.tasks.find((row) => matchWhere(row, args?.where));
        if (!task) {
          return null;
        }
        if (args?.include?.files) {
          return {
            ...task,
            files: store.files.filter((file) => file.taskId === task.id),
          };
        }
        return task;
      },
      async findUnique(args: Row) {
        const task = store.tasks.find((row) => row.id === args.where.id);
        if (!task) {
          return null;
        }
        if (args.include?.files) {
          return {
            ...task,
            files: store.files.filter((file) => file.taskId === task.id),
          };
        }
        return task;
      },
      async update({ where, data }: { where: Row; data: Row }) {
        const task = store.tasks.find((row) => row.id === where.id);
        if (!task) {
          throw new Error(`task ${where.id} missing`);
        }
        Object.assign(task, data, { updatedAt: new Date() });
        return task;
      },
      async delete({ where }: { where: Row }) {
        const index = store.tasks.findIndex((row) => row.id === where.id);
        if (index < 0) {
          throw new Error(`task ${where.id} missing`);
        }
        const [task] = store.tasks.splice(index, 1);
        return task;
      },
    };
    file = {
      async create({ data }: { data: Row }) {
        const file = {
          id: randomUUID(),
          ...data,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        store.files.push(file);
        return file;
      },
    };
    message = {
      async create({ data }: { data: Row }) {
        const message = {
          id: randomUUID(),
          summaryId: null,
          ...data,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        store.messages.push(message);
        return message;
      },
      async findMany(args?: Row) {
        return pageRows(
          store.messages.filter((message) => matchWhere(message, args?.where)),
          args,
        );
      },
      async updateMany() {
        return { count: 0 };
      },
    };
    summary = {
      async findFirst() {
        return null;
      },
      async findMany() {
        return [];
      },
    };
  }

  return { PrismaService };
});

jest.mock('../agent/agent.scheduler', () => ({
  AgentScheduler: class AgentScheduler {
    async onModuleInit() {}
    async handleCron() {}
  },
}));

const request = require('supertest');
const { io } = require('socket.io-client');

const originalListen = Server.prototype.listen;
let httpServer: Server | undefined;

(Server.prototype as unknown as { listen: (...args: unknown[]) => unknown }).listen =
  function (this: Server, ...args: unknown[]) {
    httpServer = this;
    return originalListen.apply(this, args as Parameters<Server['listen']>);
  };

function seedPrivateTask(overrides: Row = {}) {
  const task = {
    id: 'task-private',
    description: TASK_SENTINEL,
    type: 'IMMEDIATE',
    status: 'COMPLETED',
    priority: 'MEDIUM',
    control: 'ASSISTANT',
    createdBy: 'USER',
    model: { provider: 'missing', name: 'none' },
    scheduledFor: null,
    createdAt: new Date(),
    updatedAt: new Date(),
    queuedAt: null,
    executedAt: null,
    completedAt: new Date(),
    error: null,
    result: null,
    ...overrides,
  };
  mockStore.tasks.push(task);
  mockStore.files.push({
    id: 'file-private',
    name: 'notes.txt',
    type: 'text/plain',
    size: FILE_SENTINEL.length,
    data: FILE_SENTINEL,
    taskId: task.id,
    createdAt: new Date(),
    updatedAt: new Date(),
  });
  mockStore.messages.push({
    id: 'message-private',
    content: [{ type: 'text', text: MESSAGE_SENTINEL }],
    role: 'USER',
    taskId: task.id,
    summaryId: null,
    createdAt: new Date(),
    updatedAt: new Date(),
  });
  return task;
}

function assertNoStoredData(body: unknown, label: string) {
  const text = JSON.stringify(body ?? null);
  if (
    text.includes(FILE_SENTINEL) ||
    text.includes(TASK_SENTINEL) ||
    text.includes(MESSAGE_SENTINEL)
  ) {
    throw new Error(`${label} returned stored task data: ${text.slice(0, 400)}`);
  }
}

function rejectionFailure(
  res: { status: number; body: unknown; headers: Record<string, string> },
  label: string,
): string | null {
  const allow = res.headers['access-control-allow-origin'];
  const stored = `tasks=${mockStore.tasks.length} files=${mockStore.files.length} messages=${mockStore.messages.length}`;
  if (res.status !== 401 && res.status !== 403) {
    return `${label} was not rejected (status ${res.status}, allow-origin ${allow ?? 'absent'}, ${stored}). Body: ${JSON.stringify(res.body).slice(0, 300)}`;
  }
  if (allow === '*' || allow === ATTACKER_ORIGIN) {
    return `${label} allows cross-origin browser reads (${allow})`;
  }
  try {
    assertNoStoredData(res.body, label);
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  return null;
}

async function call(
  method: 'get' | 'post' | 'delete',
  url: string,
  body?: unknown,
  headers?: Record<string, string>,
) {
  let req = request(httpServer)[method](url)
    .set('Origin', ATTACKER_ORIGIN)
    .set('Content-Type', 'application/json');
  for (const [key, value] of Object.entries(headers ?? {})) {
    req = req.set(key, value);
  }
  if (body !== undefined) {
    req = req.send(body);
  }
  return req;
}

describe('unauthenticated task API', () => {
  beforeAll(async () => {
    process.env.PORT = PORT;
    delete process.env.ANTHROPIC_API_KEY;
    delete process.env.OPENAI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    delete process.env.BYTEBOT_LLM_PROXY_URL;
    delete process.env.BYTEBOT_DESKTOP_BASE_URL;
    delete process.env.BYTEBOT_ANALYTICS_ENDPOINT;
    resetStore();
    await import('../main');
    const started = Date.now();
    while (!httpServer?.listening) {
      if (Date.now() - started > 30000) {
        throw new Error('task service did not listen');
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  });

  afterAll(async () => {
    if (httpServer) {
      httpServer.closeAllConnections?.();
      await Promise.race([
        new Promise<void>((resolve) => httpServer!.close(() => resolve())),
        new Promise<void>((resolve) => setTimeout(resolve, 500)),
      ]);
    }
    Server.prototype.listen = originalListen;
  });

  beforeEach(() => {
    resetStore();
  });

  const createBody = {
    description: TASK_SENTINEL,
    files: [
      {
        name: 'notes.txt',
        type: 'text/plain',
        size: 32,
        base64: 'data:text/plain;base64,ZmlsZS1zZW50aW5lbC11cGxvYWRlZC1ieXRlcw==',
      },
    ],
  };

  const credentialSets: Record<string, string>[] = [
    {},
    {
      Authorization: PLACEHOLDER_AUTHORIZATION,
      Cookie: PLACEHOLDER_COOKIE,
    },
  ];

  it.each(credentialSets)(
    'rejects task create before writing the task or uploaded file bytes %j',
    async (headers) => {
      const res = await call('post', `${API_PREFIX}/tasks`, createBody, headers);
      const failure = rejectionFailure(res, `POST ${API_PREFIX}/tasks`);
      expect(failure).toBeNull();
      expect(mockStore.tasks).toHaveLength(0);
      expect(mockStore.files).toHaveLength(0);
      expect(mockStore.messages).toHaveLength(0);
    },
  );

  it.each(credentialSets)(
    'rejects task list, fetch, and message reads %j',
    async (headers) => {
      seedPrivateTask();
      const reads: Array<['get', string]> = [
        ['get', `${API_PREFIX}/tasks`],
        ['get', `${API_PREFIX}/tasks?page=1&limit=10`],
        ['get', `${API_PREFIX}/tasks/task-private`],
        ['get', `${API_PREFIX}/tasks/task-private/messages`],
        ['get', `${API_PREFIX}/tasks/task-private/messages/raw`],
        ['get', `${API_PREFIX}/tasks/task-private/messages/processed`],
        ['get', `${API_PREFIX}/tasks/models`],
      ];
      const failures: string[] = [];
      for (const [method, url] of reads) {
        const res = await call(method, url, undefined, headers);
        const failure = rejectionFailure(res, `${method.toUpperCase()} ${url}`);
        if (failure) {
          failures.push(failure);
        }
      }
      expect(failures).toEqual([]);
      expect(mockStore.tasks).toHaveLength(1);
      expect(mockStore.files).toHaveLength(1);
      expect(mockStore.messages).toHaveLength(1);
    },
  );

  it.each(credentialSets)(
    'rejects message create, takeover, resume, cancel, and delete before changing the task %j',
    async (headers) => {
      const cases: Array<{
        method: 'post' | 'delete';
        url: string;
        body?: unknown;
        control: string;
        status: string;
      }> = [
        {
          method: 'post',
          url: `${API_PREFIX}/tasks/task-private/messages`,
          body: { message: MESSAGE_SENTINEL },
          control: 'ASSISTANT',
          status: 'COMPLETED',
        },
        {
          method: 'post',
          url: `${API_PREFIX}/tasks/task-private/takeover`,
          control: 'ASSISTANT',
          status: 'NEEDS_HELP',
        },
        {
          method: 'post',
          url: `${API_PREFIX}/tasks/task-private/resume`,
          control: 'USER',
          status: 'NEEDS_HELP',
        },
        {
          method: 'post',
          url: `${API_PREFIX}/tasks/task-private/cancel`,
          control: 'ASSISTANT',
          status: 'NEEDS_HELP',
        },
        {
          method: 'delete',
          url: `${API_PREFIX}/tasks/task-private`,
          control: 'ASSISTANT',
          status: 'COMPLETED',
        },
      ];

      const failures: string[] = [];
      for (const entry of cases) {
        resetStore();
        seedPrivateTask({ control: entry.control, status: entry.status });
        const before = {
          tasks: mockStore.tasks.length,
          files: mockStore.files.length,
          messages: mockStore.messages.length,
          control: mockStore.tasks[0].control,
          status: mockStore.tasks[0].status,
          description: mockStore.tasks[0].description,
        };
        const res = await call(entry.method, entry.url, entry.body, headers);
        const failure = rejectionFailure(
          res,
          `${entry.method.toUpperCase()} ${entry.url}`,
        );
        if (failure) {
          failures.push(failure);
        }
        if (
          mockStore.tasks.length !== before.tasks ||
          mockStore.files.length !== before.files ||
          mockStore.messages.length !== before.messages ||
          mockStore.tasks[0]?.control !== before.control ||
          mockStore.tasks[0]?.status !== before.status ||
          mockStore.tasks[0]?.description !== before.description
        ) {
          failures.push(
            `${entry.method.toUpperCase()} ${entry.url} changed stored task state (tasks=${mockStore.tasks.length}, messages=${mockStore.messages.length}, control=${mockStore.tasks[0]?.control}, status=${mockStore.tasks[0]?.status})`,
          );
        }
      }
      expect(failures).toEqual([]);
    },
  );

  it('rejects a cross-origin preflight for the task collection', async () => {
    const res = await request(httpServer)
      .options(`${API_PREFIX}/tasks`)
      .set('Origin', ATTACKER_ORIGIN)
      .set('Access-Control-Request-Method', 'POST');
    const allow = res.headers['access-control-allow-origin'];
    if (allow === '*' || allow === ATTACKER_ORIGIN) {
      throw new Error(
        `OPTIONS ${API_PREFIX}/tasks allows cross-origin browser calls (${allow})`,
      );
    }
  });

  it('rejects an unauthenticated task websocket before it can join a task room', async () => {
    const address = httpServer!.address() as AddressInfo;
    const socket = io(`http://127.0.0.1:${address.port}`, {
      transports: ['websocket'],
      reconnection: false,
      timeout: 2000,
      extraHeaders: { Origin: ATTACKER_ORIGIN },
    });
    const received: unknown[] = [];
    let outcome = 'timeout';
    socket.on('task_created', (payload: unknown) => received.push(payload));
    socket.on('task_updated', (payload: unknown) => received.push(payload));
    socket.on('new_message', (payload: unknown) => received.push(payload));
    socket.on('connect', () => {
      outcome = 'connected';
      socket.emit('join_task', 'task-private');
    });
    socket.on('connect_error', () => {
      outcome = 'rejected';
    });
    socket.on('disconnect', () => {
      if (!socket.connected) {
        outcome = 'rejected';
      }
    });

    try {
      await new Promise((resolve) => setTimeout(resolve, 1500));

      if (socket.connected || outcome === 'connected') {
        throw new Error(
          `unauthenticated websocket stayed open (outcome ${outcome}, events ${received.length})`,
        );
      }
      if (outcome !== 'rejected') {
        throw new Error(
          `websocket did not reject the caller (outcome ${outcome})`,
        );
      }
      expect(received).toHaveLength(0);
    } finally {
      socket.close();
    }
  });
});
