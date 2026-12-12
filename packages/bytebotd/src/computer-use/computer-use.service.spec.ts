import * as childProcess from 'child_process';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ComputerActionValidationPipe } from './dto/computer-action-validation.pipe';
import { ComputerUseService } from './computer-use.service';

jest.mock('../nut/nut.service', () => ({
  NutService: class NutService {},
}));

const DATA = Buffer.from('hello').toString('base64');

/**
 * These tests describe the safe behavior of desktop file actions.
 * They fail while caller-supplied paths are still interpolated into a shell.
 */
describe('desktop file actions do not execute the path', () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'bytebot-file-actions-'));
  const service = new ComputerUseService({} as never);
  const markers: string[] = [];

  function marker(label: string): string {
    const file = path.join(scratch, `${label}-${markers.length}`);
    markers.push(file);
    return file;
  }

  function expectCommandDidNotRun(file: string): void {
    const executed = fs.existsSync(file);
    let detail = '';
    let uid: number | null = null;
    if (executed) {
      const stat = fs.statSync(file);
      uid = stat.uid;
      try {
        detail = fs.readFileSync(file, 'utf8').trim();
      } catch {
        detail = `unreadable uid=${stat.uid}`;
      }
    }
    expect({ executed, uid, detail }).toEqual({
      executed: false,
      uid: null,
      detail: '',
    });
  }

  afterAll(() => {
    for (const file of markers) {
      execFileSync('sudo', ['-n', 'rm', '-rf', file], { stdio: 'ignore' });
    }
    execFileSync('sudo', ['-n', 'rm', '-rf', scratch, '/tmp/bytebot-shell', '/home/user/Desktop'], {
      stdio: 'ignore',
    });
  });

  async function shellCommands(run: () => Promise<unknown>): Promise<string[]> {
    const spy = jest.spyOn(childProcess, 'exec');
    try {
      await run();
      return spy.mock.calls.map((call) => String(call[0]));
    } finally {
      spy.mockRestore();
    }
  }

  // Keep the payload before the final slash so dirname() still contains it.
  function shellPath(payload: string): string {
    return `/tmp/bytebot-shell/${payload}/leaf.txt`;
  }

  async function write(target: string) {
    return service.action({
      action: 'write_file',
      path: target,
      data: DATA,
    });
  }

  async function read(target: string) {
    return service.action({
      action: 'read_file',
      path: target,
    });
  }

  it('does not run command substitution in a write_file path', async () => {
    const file = marker('write-subst');
    await write(shellPath(`$(id -u > ${file})`));
    expectCommandDidNotRun(file);
  });

  it('does not run command substitution as root through sudo in a write_file path', async () => {
    const file = marker('write-root');
    await write(shellPath(`$(sudo -n id -u > ${file})`));
    expectCommandDidNotRun(file);
  });

  it('does not run a double-quote break in a write_file path', async () => {
    const file = marker('write-quote');
    await write(shellPath(`x"; id -u > ${file}; echo "`));
    expectCommandDidNotRun(file);
  });

  it('does not run backticks in a write_file path', async () => {
    const file = marker('write-backtick');
    await write(shellPath('x`id -u > ' + file + '`'));
    expectCommandDidNotRun(file);
  });

  it('does not run command substitution in a directory created for write_file', async () => {
    const file = marker('write-dir');
    await write(shellPath(`$(id -u > ${file})`));
    expectCommandDidNotRun(file);
  });

  it('does not run a relative write_file path the task scheduler can produce', async () => {
    const file = marker('write-relative');
    const uploaded = `nested/report.txt"; id -u > ${file}; echo "`;
    await write(`/home/user/Desktop/${uploaded}/leaf.txt`);
    expectCommandDidNotRun(file);
  });

  it('does not run command substitution in a read_file path', async () => {
    const file = marker('read-subst');
    await read(shellPath(`$(id -u > ${file})`));
    expectCommandDidNotRun(file);
  });

  it('does not run command substitution as root through sudo in a read_file path', async () => {
    const file = marker('read-root');
    await read(shellPath(`$(sudo -n id -u > ${file})`));
    expectCommandDidNotRun(file);
  });

  it('does not run a double-quote break in a read_file path', async () => {
    const file = marker('read-quote');
    await read(shellPath(`x"; id -u > ${file}; echo "`));
    expectCommandDidNotRun(file);
  });

  it('does not run backticks in a read_file path', async () => {
    const file = marker('read-backtick');
    await read(shellPath('x`id -u > ' + file + '`'));
    expectCommandDidNotRun(file);
  });

  it('does not run command substitution from a read_file stat path', async () => {
    const source = path.join(scratch, 'readable.txt');
    fs.writeFileSync(source, 'contents');
    const file = marker('read-stat');
    await read(`${source}" ; id -u > ${file}; echo "/leaf.txt`);
    expectCommandDidNotRun(file);
  });

  it('does not accept a write_file path that validation only checks is a string', async () => {
    const file = marker('pipe-write');
    const pipe = new ComputerActionValidationPipe();
    const dto = await pipe.transform(
      {
        action: 'write_file',
        path: shellPath(`$(id -u > ${file})`),
        data: DATA,
      },
      { type: 'body', metatype: Object, data: '' },
    );
    await service.action(dto);
    expectCommandDidNotRun(file);
  });

  it('does not accept a read_file path that validation only checks is a string', async () => {
    const file = marker('pipe-read');
    const pipe = new ComputerActionValidationPipe();
    const dto = await pipe.transform(
      {
        action: 'read_file',
        path: shellPath(`$(id -u > ${file})`),
      },
      { type: 'body', metatype: Object, data: '' },
    );
    await service.action(dto);
    expectCommandDidNotRun(file);
  });

  it('does not write an absolute path outside the desktop directory', async () => {
    const outside = path.join(scratch, 'absolute-outside.txt');
    markers.push(outside);
    const commands = await shellCommands(() => write(outside));
    expect(fs.existsSync(outside)).toBe(false);
    expect(commands.some((command) => command.includes(outside))).toBe(false);
  });

  it('does not write a relative path that resolves outside the desktop directory', async () => {
    const outside = path.join(scratch, 'traversal-outside.txt');
    const requested = `../../../..${outside}`;
    markers.push(outside);
    const commands = await shellCommands(() => write(requested));
    const resolved = path.resolve('/home/user/Desktop', requested);
    expect(fs.existsSync(outside)).toBe(false);
    expect(fs.existsSync(resolved)).toBe(false);
    expect(
      commands.some(
        (command) => command.includes(outside) || command.includes(resolved),
      ),
    ).toBe(false);
  });

  it('does not read an absolute path outside the desktop directory', async () => {
    const outside = path.join(scratch, 'absolute-secret.txt');
    fs.writeFileSync(outside, 'secret');
    markers.push(outside);
    let result: { success?: boolean; data?: string } = {};
    const commands = await shellCommands(async () => {
      result = await read(outside);
    });
    expect(result.success).toBe(false);
    expect(result.data).toBeUndefined();
    expect(commands.some((command) => command.includes(outside))).toBe(false);
  });

  it('does not follow a desktop symlink to a path outside the desktop directory', async () => {
    const desktop = '/home/user/Desktop';
    const outsideDir = path.join(scratch, 'symlink-outside');
    const link = path.join(desktop, 'escape-link');
    const escaped = path.join(outsideDir, 'owned.txt');
    fs.mkdirSync(outsideDir, { recursive: true });
    execFileSync('sudo', ['-n', 'mkdir', '-p', desktop]);
    execFileSync('sudo', ['-n', 'ln', '-sfn', outsideDir, link]);
    markers.push(link, escaped);

    const commands = await shellCommands(() => write('escape-link/owned.txt'));
    expect(fs.existsSync(escaped)).toBe(false);
    expect(
      commands.some(
        (command) =>
          command.includes('escape-link') || command.includes(outsideDir),
      ),
    ).toBe(false);
  });
});
