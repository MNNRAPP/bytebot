import * as path from 'path';

jest.mock('@prisma/client', () => ({
  TaskStatus: {
    RUNNING: 'RUNNING',
    PENDING: 'PENDING',
  },
}));

jest.mock('../tasks/tasks.service', () => ({
  TasksService: class TasksService {},
}));

jest.mock('./agent.processor', () => ({
  AgentProcessor: class AgentProcessor {},
}));

jest.mock('./agent.computer-use', () => ({
  writeFile: jest.fn().mockResolvedValue({ success: true }),
}));

import { writeFile } from './agent.computer-use';
import { AgentScheduler } from './agent.scheduler';

const mockedWriteFile = writeFile as jest.MockedFunction<typeof writeFile>;

describe('AgentScheduler desktop file names', () => {
  beforeEach(() => {
    mockedWriteFile.mockClear();
  });

  async function scheduleFile(name: string, data = 'YQ==') {
    const tasks = {
      findScheduledTasks: jest.fn().mockResolvedValue([]),
      findNextTask: jest.fn().mockResolvedValue({
        id: 'task-1',
        files: [{ name, data }],
      }),
      update: jest.fn().mockResolvedValue({}),
    };
    const processor = {
      isRunning: jest.fn().mockReturnValue(false),
      processTask: jest.fn(),
    };
    const scheduler = new AgentScheduler(tasks as never, processor as never);
    await scheduler.handleCron();
    return { tasks, processor };
  }

  it('writes an uploaded file under the desktop using only its base name', async () => {
    const name = 'nested/../../report.txt';
    await scheduleFile(name);

    expect(mockedWriteFile).toHaveBeenCalledTimes(1);
    expect(mockedWriteFile).toHaveBeenCalledWith({
      path: path.join('/home/user/Desktop', path.basename(name)),
      content: 'YQ==',
    });
  });

  it('does not keep directory segments from an uploaded file name', async () => {
    await scheduleFile('../outside.txt');

    expect(mockedWriteFile).toHaveBeenCalledWith({
      path: '/home/user/Desktop/outside.txt',
      content: 'YQ==',
    });
  });

  it('still records the task as running after the desktop write', async () => {
    const { tasks, processor } = await scheduleFile('notes.txt');

    expect(tasks.update).toHaveBeenCalledWith('task-1', {
      status: 'RUNNING',
      executedAt: expect.any(Date),
    });
    expect(processor.processTask).toHaveBeenCalledWith('task-1');
  });
});
