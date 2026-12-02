import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ElMessageBox } from 'element-plus';
import { performStepUp } from '@/support/step-up-provider';
import { requestStepUp, stepUpContext, withRestStepUp } from '@/support/step-up';

vi.mock('element-plus', () => ({ ElMessageBox: { confirm: vi.fn() } }));
vi.mock('@/support/step-up-provider', () => ({ performStepUp: vi.fn() }));

const context = () => ({
  environment: 'test', origin: window.location.origin, scopes: ['instanceId:i-123'], maxLifetime: 5400
});
const challenge = () => ({ errorCode: 'ACCESS_DENIED_STEPUP', stepUpContext: context() });
const axiosError = (status: number, data: unknown) => ({ isAxiosError: true, response: { status, data } });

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

  it('does not retry without a token', async () => {
    vi.mocked(performStepUp).mockResolvedValue('');
    const operation = vi.fn().mockRejectedValue(axiosError(403, challenge()));
    await expect(withRestStepUp(operation, null, vi.fn())).rejects.toThrow('did not return a token');
    expect(operation).toHaveBeenCalledTimes(1);
  });

  it('retries a challenged REST request once with the returned token', async () => {
    const operation = vi.fn().mockRejectedValueOnce(axiosError(403, challenge())).mockResolvedValue('ok');
    const onSuccess = vi.fn();
    await expect(withRestStepUp(operation, null, onSuccess)).resolves.toBe('ok');
    expect(operation.mock.calls).toEqual([[null], ['test-token']]);
    expect(onSuccess).toHaveBeenCalledWith('test-token');
    expect(performStepUp).toHaveBeenCalledWith(context());
  });

  it('does not prompt on ordinary denial', async () => {
    const error = axiosError(401, { errorCode: 'ACCESS_DENIED' });
    await expect(withRestStepUp(vi.fn().mockRejectedValue(error), null, vi.fn())).rejects.toBe(error);
    expect(ElMessageBox.confirm).not.toHaveBeenCalled();
  });

  it('does not retry again if the new token is rejected', async () => {
    const error = axiosError(403, challenge());
    const operation = vi.fn().mockRejectedValue(error);
    const onSuccess = vi.fn();
    await expect(withRestStepUp(operation, null, onSuccess)).rejects.toBe(error);
    expect(operation).toHaveBeenCalledTimes(2);
    expect(onSuccess).not.toHaveBeenCalled();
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

  it('does not retry if confirmation is cancelled', async () => {
    vi.mocked(ElMessageBox.confirm).mockRejectedValue('cancel');
    const operation = vi.fn().mockRejectedValue(axiosError(403, challenge()));
    await expect(withRestStepUp(operation, null, vi.fn())).rejects.toBe('cancel');
    expect(operation).toHaveBeenCalledTimes(1);
    expect(performStepUp).not.toHaveBeenCalled();
  });
});
