import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ElMessageBox } from 'element-plus';
import { performStepUp } from '@/plugins/netflix/stairmaster';
import { requestStepUp, stepUpContext } from '@/plugins/netflix/step-up-flow';

vi.mock('element-plus', () => ({ ElMessageBox: { confirm: vi.fn() } }));
vi.mock('@/plugins/netflix/stairmaster', () => ({ performStepUp: vi.fn() }));

const context = () => ({
  environment: 'test', origin: window.location.origin, scopes: ['instanceId:i-123'], maxLifetime: 5400
});
const challenge = () => ({ errorCode: 'ACCESS_DENIED_STEPUP', stepUpContext: context() });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(ElMessageBox.confirm).mockResolvedValue('confirm');
  vi.mocked(performStepUp).mockResolvedValue('test-token');
});

describe('step-up challenges', () => {
  it('rejects a challenge for a different origin', async () => {
    const invalid = { ...context(), origin: 'https://foreign.invalid' };
    expect(stepUpContext({ stepUpContext: invalid })).toBeNull();
    await expect(requestStepUp({ stepUpContext: invalid })).rejects.toThrow('Invalid step-up challenge');
    expect(performStepUp).not.toHaveBeenCalled();
  });

  it('rejects a malformed context without opening a popup', async () => {
    const bad = { ...context(), scopes: [] };
    await expect(requestStepUp({ stepUpContext: bad })).rejects.toThrow('Invalid step-up challenge');
    expect(ElMessageBox.confirm).not.toHaveBeenCalled();
    expect(performStepUp).not.toHaveBeenCalled();
  });

  it('shares one prompt for concurrent requests with the same context', async () => {
    const a = requestStepUp(challenge());
    const b = requestStepUp(challenge());
    await expect(Promise.all([a, b])).resolves.toEqual(['test-token', 'test-token']);
    expect(ElMessageBox.confirm).toHaveBeenCalledTimes(1);
    expect(performStepUp).toHaveBeenCalledTimes(1);
  });

  it('serializes popups for different scopes', async () => {
    let finish!: (token: string) => void;
    vi.mocked(performStepUp).mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
    const first = requestStepUp(challenge());
    const second = requestStepUp({ stepUpContext: { ...context(), scopes: ['instanceId:i-456'] } });
    await vi.waitFor(() => expect(performStepUp).toHaveBeenCalledTimes(1));
    expect(ElMessageBox.confirm).toHaveBeenCalledTimes(1);
    finish('first-token');
    await expect(first).resolves.toBe('first-token');
    await expect(second).resolves.toBe('test-token');
    expect(ElMessageBox.confirm).toHaveBeenCalledTimes(2);
  });
});
