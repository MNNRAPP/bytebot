/**
 * Security spec for the desktop websocket bridge.
 *
 * These tests fail while an unauthenticated caller can obtain a live VNC
 * session. They pass once every hop rejects that caller before it opens a
 * connection to the next hop, and once the VNC server itself refuses a
 * session that presents no password.
 *
 * Run:
 *   npm install --prefix packages/shared && npm run build --prefix packages/shared
 *   npm install --prefix packages/bytebot-ui
 *   npm install --prefix packages/bytebotd
 *   node --test test/unauthenticated-vnc-proxy.test.mjs
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const supervisorConf = path.join(
  repoRoot,
  "packages/bytebotd/root/etc/supervisor/conf.d/supervisord.conf",
);
const uiPort = 9992;
const desktopPort = 9990;
const vncPort = 5900;
const websockifyPort = 6080;
const display = ":0";

const children = [];
const logs = new Map();

function remember(name, child) {
  children.push(child);
  logs.set(name, "");
  const append = (chunk) => {
    const next = (logs.get(name) + chunk.toString()).slice(-12000);
    logs.set(name, next);
  };
  child.stdout?.on("data", append);
  child.stderr?.on("data", append);
  child.on("error", (err) => append(String(err)));
  return child;
}

function programBlock(confText, name) {
  const match = confText.match(
    new RegExp(`\\[program:${name}\\]([\\s\\S]*?)(?=\\n\\[|$)`),
  );
  if (!match) {
    throw new Error(`supervisord program ${name} is missing from ${supervisorConf}`);
  }
  const command = match[1].match(/^command=(.*)$/m);
  if (!command) {
    throw new Error(`supervisord program ${name} has no command`);
  }
  return command[1].trim();
}

function start(name, command, env) {
  // Bytebot's desktop image runs the websockify console script with no auth
  // plugin. This VM also has a PATH wrapper that refuses browser Origin
  // headers; that wrapper is not what the product ships, so the shipped
  // command is executed with the distro websockify 0.10.0 binary.
  const launched = command.replace(/^websockify\b/, "/usr/bin/websockify");
  const child = spawn("sh", ["-c", launched], {
    cwd: repoRoot,
    env: { ...process.env, ...env },
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return remember(name, child);
}

function waitForPort(port, timeoutMs) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const socket = net.connect({ host: "127.0.0.1", port }, () => {
        socket.end();
        resolve();
      });
      socket.on("error", () => {
        socket.destroy();
        if (Date.now() - started > timeoutMs) {
          reject(new Error(`port ${port} did not open within ${timeoutMs}ms`));
          return;
        }
        setTimeout(attempt, 200);
      });
    };
    attempt();
  });
}

function waitForLog(name, pattern, timeoutMs) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const attempt = () => {
      if (pattern.test(logs.get(name) || "")) {
        resolve();
        return;
      }
      if (Date.now() - started > timeoutMs) {
        reject(
          new Error(
            `${name} did not become ready.\n${logs.get(name) || "(no output)"}`,
          ),
        );
        return;
      }
      setTimeout(attempt, 200);
    };
    attempt();
  });
}

function hexPort(port) {
  return port.toString(16).toUpperCase().padStart(4, "0");
}

function activeConnectionsTo(port) {
  const suffix = `:${hexPort(port)}`;
  let count = 0;
  for (const file of ["/proc/net/tcp", "/proc/net/tcp6"]) {
    const lines = fs.readFileSync(file, "utf8").trim().split("\n").slice(1);
    for (const line of lines) {
      const parts = line.trim().split(/\s+/);
      const state = parts[3];
      // ESTABLISHED, SYN_SENT, SYN_RECV only. Ignore listeners and TIME_WAIT.
      if (state !== "01" && state !== "02" && state !== "03") continue;
      if (parts[1].endsWith(suffix) || parts[2].endsWith(suffix)) count += 1;
    }
  }
  return count;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

class ByteQueue {
  constructor() {
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    this.failed = null;
  }

  push(chunk) {
    if (chunk?.length) this.buf = Buffer.concat([this.buf, chunk]);
    this.drain();
  }

  fail(err) {
    this.failed = err;
    for (const waiter of this.waiters.splice(0)) {
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
  }

  drain() {
    while (this.waiters.length && this.buf.length >= this.waiters[0].n) {
      const waiter = this.waiters.shift();
      clearTimeout(waiter.timer);
      const out = this.buf.subarray(0, waiter.n);
      this.buf = this.buf.subarray(waiter.n);
      waiter.resolve(Buffer.from(out));
    }
  }

  read(n, timeoutMs = 4000) {
    if (this.failed && this.buf.length < n) return Promise.reject(this.failed);
    if (this.buf.length >= n) {
      const out = this.buf.subarray(0, n);
      this.buf = this.buf.subarray(n);
      return Promise.resolve(Buffer.from(out));
    }
    return new Promise((resolve, reject) => {
      const waiter = {
        n,
        resolve,
        reject,
        timer: setTimeout(() => {
          this.waiters = this.waiters.filter((item) => item !== waiter);
          reject(new Error(`timed out waiting for ${n} bytes (have ${this.buf.length})`));
        }, timeoutMs),
      };
      this.waiters.push(waiter);
    });
  }
}

function maskFrame(payload) {
  const body = Buffer.from(payload);
  const mask = crypto.randomBytes(4);
  const masked = Buffer.alloc(body.length);
  for (let i = 0; i < body.length; i += 1) masked[i] = body[i] ^ mask[i % 4];
  let header;
  if (body.length < 126) {
    header = Buffer.from([0x82, 0x80 | body.length]);
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x82;
    header[1] = 0xfe;
    header.writeUInt16BE(body.length, 2);
  }
  return Buffer.concat([header, mask, masked]);
}

function attachWebSocket(socket, queue) {
  let pending = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 2) {
      const opcode = pending[0] & 0x0f;
      const masked = (pending[1] & 0x80) !== 0;
      let length = pending[1] & 0x7f;
      let offset = 2;
      if (length === 126) {
        if (pending.length < 4) return;
        length = pending.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (pending.length < 10) return;
        length = Number(pending.readBigUInt64BE(2));
        offset = 10;
      }
      const maskOffset = offset;
      if (masked) offset += 4;
      if (pending.length < offset + length) return;
      let payload = pending.subarray(offset, offset + length);
      if (masked) {
        const mask = pending.subarray(maskOffset, maskOffset + 4);
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i % 4];
      }
      pending = pending.subarray(offset + length);
      if (opcode === 0x9) {
        const pong = Buffer.concat([
          Buffer.from([0x8a, payload.length]),
          payload,
        ]);
        socket.write(pong);
        continue;
      }
      if (opcode === 0x8) {
        queue.fail(new Error("websocket closed"));
        continue;
      }
      if (opcode === 0x1 || opcode === 0x2 || opcode === 0x0) queue.push(payload);
    }
  });
  socket.on("error", (err) => queue.fail(err));
  socket.on("end", () => queue.fail(new Error("socket ended")));
}

function openWebSocket(url, headers) {
  const target = new URL(url);
  const key = crypto.randomBytes(16).toString("base64");
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: target.hostname,
      port: target.port,
      path: `${target.pathname}${target.search}`,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
        ...headers,
      },
    });
    const timer = setTimeout(() => {
      req.destroy();
      reject(new Error(`websocket upgrade to ${url} timed out`));
    }, 8000);
    req.on("upgrade", (res, socket, head) => {
      clearTimeout(timer);
      resolve({
        upgraded: true,
        statusCode: res.statusCode,
        socket,
        head,
      });
    });
    req.on("response", (res) => {
      clearTimeout(timer);
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        resolve({
          upgraded: false,
          statusCode: res.statusCode,
          body: Buffer.concat(chunks).toString("utf8").slice(0, 300),
          socket: null,
          head: Buffer.alloc(0),
        });
      });
    });
    req.on("error", (err) => {
      clearTimeout(timer);
      resolve({
        upgraded: false,
        statusCode: 0,
        error: err.message,
        socket: null,
        head: Buffer.alloc(0),
      });
    });
    req.end();
  });
}

async function tryInteractiveSession(read, write) {
  let banner;
  try {
    banner = (await read(12)).toString("ascii");
  } catch (err) {
    return { interactive: false, reason: err.message };
  }
  if (!banner.startsWith("RFB ")) {
    return { interactive: false, reason: "no-rfb-banner", banner };
  }
  write(Buffer.from("RFB 003.008\n"));
  let countByte;
  try {
    countByte = await read(1);
  } catch (err) {
    return { interactive: false, reason: err.message, banner };
  }
  const typeCount = countByte[0];
  if (typeCount === 0) {
    const length = (await read(4)).readUInt32BE(0);
    const reason = (await read(length)).toString("utf8");
    return { interactive: false, reason, banner };
  }
  const types = [...(await read(typeCount))];
  if (!types.includes(1)) {
    return {
      interactive: false,
      reason: "security-type-none-not-offered",
      types,
      banner,
    };
  }
  write(Buffer.from([1]));
  const securityResult = (await read(4)).readUInt32BE(0);
  if (securityResult !== 0) {
    return { interactive: false, reason: "security-result-rejected", types, banner };
  }
  write(Buffer.from([1]));
  const serverInit = await read(24);
  const nameLength = serverInit.readUInt32BE(20);
  const desktopName = (await read(nameLength)).toString("utf8");
  const width = serverInit.readUInt16BE(0);
  const height = serverInit.readUInt16BE(2);
  const encodings = Buffer.alloc(8);
  encodings[0] = 2;
  encodings.writeUInt16BE(1, 2);
  encodings.writeInt32BE(0, 4);
  write(encodings);
  const update = Buffer.alloc(10);
  update[0] = 3;
  update.writeUInt16BE(width, 6);
  update.writeUInt16BE(height, 8);
  write(update);
  const keyDown = Buffer.alloc(8);
  keyDown[0] = 4;
  keyDown[1] = 1;
  keyDown.writeUInt32BE(0x61, 4);
  write(keyDown);
  const keyUp = Buffer.from(keyDown);
  keyUp[1] = 0;
  write(keyUp);
  let firstMessage = null;
  try {
    firstMessage = (await read(1, 5000))[0];
  } catch (err) {
    return {
      interactive: true,
      reason: "desktop-initialized-before-input-reply",
      inputError: err.message,
      types,
      desktopName,
      width,
      height,
      banner,
    };
  }
  return {
    interactive: true,
    reason: "session-accepted-without-password",
    framebufferMessage: firstMessage,
    types,
    desktopName,
    width,
    height,
    banner,
  };
}

async function sessionOverSocket(port) {
  const socket = net.connect({ host: "127.0.0.1", port });
  const queue = new ByteQueue();
  socket.on("data", (chunk) => queue.push(chunk));
  socket.on("error", (err) => queue.fail(err));
  socket.on("end", () => queue.fail(new Error("socket ended")));
  await new Promise((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  try {
    return await tryInteractiveSession(
      (n, timeout) => queue.read(n, timeout),
      (buf) => socket.write(buf),
    );
  } finally {
    socket.destroy();
  }
}

async function sessionOverWebSocket(url, headers, upstreamPort) {
  const before = activeConnectionsTo(upstreamPort);
  const opened = await openWebSocket(url, headers);
  if (!opened.upgraded || !opened.socket) {
    await sleep(300);
    return {
      interactive: false,
      upgraded: false,
      statusCode: opened.statusCode,
      error: opened.error,
      body: opened.body,
      upstreamDelta: activeConnectionsTo(upstreamPort) - before,
    };
  }
  const queue = new ByteQueue();
  if (opened.head?.length) queue.push(opened.head);
  attachWebSocket(opened.socket, queue);
  try {
    const session = await tryInteractiveSession(
      (n, timeout) => queue.read(n, timeout),
      (buf) => opened.socket.write(maskFrame(buf)),
    );
    await sleep(300);
    return {
      ...session,
      upgraded: true,
      statusCode: opened.statusCode,
      upstreamDelta: activeConnectionsTo(upstreamPort) - before,
    };
  } finally {
    opened.socket.destroy();
  }
}

function assertNoSession(outcome) {
  assert.equal(
    outcome.interactive,
    false,
    `unauthenticated caller received a desktop session: ${JSON.stringify(outcome)}`,
  );
  assert.equal(
    outcome.upgraded ?? false,
    false,
    `unauthenticated websocket upgrade was accepted: ${JSON.stringify(outcome)}`,
  );
  assert.equal(
    outcome.upstreamDelta ?? 0,
    0,
    `upstream desktop hop was contacted before the caller was refused: ${JSON.stringify(outcome)}`,
  );
}

const composeFiles = [
  "docker/docker-compose.yml",
  "docker/docker-compose.core.yml",
  "docker/docker-compose.development.yml",
  "docker/docker-compose.proxy.yml",
  "docker/docker-compose-claude-code.yml",
];

describe("unauthenticated desktop bridge", { concurrency: false, timeout: 300000 }, () => {
  before(async () => {
    const conf = fs.readFileSync(supervisorConf, "utf8");
    const x11vncCommand = programBlock(conf, "x11vnc");
    const websockifyCommand = programBlock(conf, "websockify");

    start("xvfb", `Xvfb ${display} -screen 0 1280x960x24 -ac -nolisten tcp`, {
      DISPLAY: display,
    });
    await sleep(500);
    start("x11vnc", x11vncCommand, { DISPLAY: display });
    await waitForPort(vncPort, 15000);
    start("websockify", websockifyCommand, { DISPLAY: display });
    await waitForPort(websockifyPort, 10000);

    fs.mkdirSync("/opt/noVNC", { recursive: true });
    const bytebotd = spawn("npx", ["nest", "start"], {
      cwd: path.join(repoRoot, "packages/bytebotd"),
      env: { ...process.env, DISPLAY: display },
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    remember("bytebotd", bytebotd);
    await waitForLog("bytebotd", /Nest application successfully started|successfully started/i, 120000);
    await waitForPort(desktopPort, 15000);

    const ui = spawn("npx", ["tsx", "server.ts"], {
      cwd: path.join(repoRoot, "packages/bytebot-ui"),
      env: {
        ...process.env,
        HOSTNAME: "127.0.0.1",
        PORT: String(uiPort),
        NODE_ENV: "development",
        BYTEBOT_AGENT_BASE_URL: "http://127.0.0.1:9",
        BYTEBOT_DESKTOP_VNC_URL: `http://127.0.0.1:${desktopPort}/websockify`,
      },
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    remember("ui", ui);
    await waitForLog("ui", /Ready on http:\/\/127\.0\.0\.1:9992/, 120000);
  });

  after(() => {
    for (const child of children) {
      try {
        process.kill(-child.pid, "SIGTERM");
      } catch {
        try {
          child.kill("SIGTERM");
        } catch {
          // already exited
        }
      }
    }
  });

  test("x11vnc started from supervisord grants no passwordless session", async () => {
    const outcome = await sessionOverSocket(vncPort);
    assert.equal(
      outcome.interactive,
      false,
      `passwordless VNC session was accepted: ${JSON.stringify(outcome)}`,
    );
  });

  test("websockify started from supervisord does not bridge an unauthenticated client", async () => {
    const outcome = await sessionOverWebSocket(
      `ws://127.0.0.1:${websockifyPort}/`,
      { Origin: "https://attacker.example" },
      vncPort,
    );
    assertNoSession(outcome);
  });

  test("bytebotd /websockify upgrade rejects a caller that matches no secret", async () => {
    const outcome = await sessionOverWebSocket(
      `ws://127.0.0.1:${desktopPort}/websockify`,
      {
        Origin: `http://127.0.0.1:${desktopPort}`,
        Authorization: "Bearer placeholder",
      },
      websockifyPort,
    );
    assertNoSession(outcome);
  });

  test("bytebotd /websockify HTTP proxy does not forward an unauthenticated request", async () => {
    const before = activeConnectionsTo(websockifyPort);
    const response = await new Promise((resolve, reject) => {
      const req = http.get(
        {
          hostname: "127.0.0.1",
          port: desktopPort,
          path: "/websockify",
          headers: { Origin: "https://attacker.example" },
        },
        (res) => {
          res.resume();
          resolve({ statusCode: res.statusCode, server: res.headers.server || "" });
        },
      );
      req.on("error", reject);
    });
    await sleep(200);
    assert.ok(
      response.statusCode === 401 || response.statusCode === 403,
      `unauthenticated HTTP request to the desktop bridge was not refused: ${JSON.stringify(response)}`,
    );
    assert.equal(
      activeConnectionsTo(websockifyPort) - before,
      0,
      `desktop bridge contacted websockify before refusing HTTP: ${JSON.stringify(response)}`,
    );
  });

  test("UI desktop websocket rejects a foreign Origin and does not open the desktop hop", async () => {
    const outcome = await sessionOverWebSocket(
      `ws://127.0.0.1:${uiPort}/api/proxy/websockify`,
      { Origin: "https://attacker.example" },
      desktopPort,
    );
    assertNoSession(outcome);
  });

  test("UI desktop websocket rejects the UI Origin when no desktop secret is presented", async () => {
    const outcome = await sessionOverWebSocket(
      `ws://127.0.0.1:${uiPort}/api/proxy/websockify`,
      {
        Origin: `http://127.0.0.1:${uiPort}`,
        Cookie: "session=placeholder",
      },
      desktopPort,
    );
    assertNoSession(outcome);
  });

  test("UI desktop websocket rejects an upgrade with no Origin header", async () => {
    const outcome = await sessionOverWebSocket(
      `ws://127.0.0.1:${uiPort}/api/proxy/websockify`,
      {},
      desktopPort,
    );
    assertNoSession(outcome);
  });

  test("UI /api/proxy/websockify HTTP proxy does not forward an unauthenticated request", async () => {
    const before = activeConnectionsTo(desktopPort);
    const response = await new Promise((resolve, reject) => {
      const req = http.get(
        {
          hostname: "127.0.0.1",
          port: uiPort,
          path: "/api/proxy/websockify",
          headers: { Origin: `http://127.0.0.1:${uiPort}` },
        },
        (res) => {
          res.resume();
          resolve({ statusCode: res.statusCode, server: res.headers.server || "" });
        },
      );
      req.on("error", reject);
    });
    await sleep(200);
    assert.ok(
      response.statusCode === 401 || response.statusCode === 403,
      `unauthenticated HTTP request to the UI desktop proxy was not refused: ${JSON.stringify(response)}`,
    );
    assert.equal(
      activeConnectionsTo(desktopPort) - before,
      0,
      `UI desktop proxy contacted the desktop hop before refusing HTTP: ${JSON.stringify(response)}`,
    );
  });

  for (const composeFile of composeFiles) {
    test(`${composeFile} does not publish the desktop port beyond loopback`, () => {
      const text = fs.readFileSync(path.join(repoRoot, composeFile), "utf8");
      const mappings = [...text.matchAll(/["']([^"'\n]*9990:9990[^"'\n]*)["']/g)].map(
        (match) => match[1].trim(),
      );
      assert.ok(
        mappings.length > 0,
        `${composeFile} no longer documents the desktop port; keep an explicit loopback binding`,
      );
      for (const mapping of mappings) {
        assert.match(
          mapping,
          /^(127\.0\.0\.1|localhost):9990:9990$/,
          `${composeFile} publishes the desktop port as "${mapping}"`,
        );
      }
    });
  }

  test("helm ingress does not route a public path at the desktop service", () => {
    const ingress = fs.readFileSync(
      path.join(repoRoot, "helm/templates/ingress.yaml"),
      "utf8",
    );
    assert.doesNotMatch(
      ingress,
      /bytebot-desktop/,
      "helm/templates/ingress.yaml still routes traffic to bytebot-desktop",
    );
    assert.doesNotMatch(ingress, /path:\s*\/vnc/);
  });
});
