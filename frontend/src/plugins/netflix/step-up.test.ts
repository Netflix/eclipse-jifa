import { beforeEach, describe, expect, it, vi } from 'vitest';
import { requestStepUp } from '@/plugins/netflix/step-up-flow';
import { stepUpPlugin } from '@/plugins/netflix/step-up';

vi.mock('@/plugins/netflix/step-up-flow', () => ({ requestStepUp: vi.fn() }));

const context = () => ({
  environment: 'test', origin: window.location.origin, scopes: ['instanceId:i-123']
});
const challenge = () => ({ errorCode: 'ACCESS_DENIED_STEPUP', stepUpContext: context() });
const restError = (status: number, data: unknown) => ({
  isAxiosError: true, response: { status, data }
});
const request = () => ({ headers: {} as Record<string, string> }) as any;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(requestStepUp).mockResolvedValue('test-token');
});

describe('the step-up request plugin', () => {
  it('enrich adds no header when no token is held', () => {
    const ctx = request();
    stepUpPlugin.enrich!(ctx);
    expect(ctx.headers).toEqual({});
  });

  it('onRestFailure returns undefined for an ordinary denial', async () => {
    await expect(
      stepUpPlugin.onRestFailure!(request(), restError(401, { errorCode: 'ACCESS_DENIED' }) as any)
    ).resolves.toBeUndefined();
    expect(requestStepUp).not.toHaveBeenCalled();
  });

  it('onRestFailure returns retry for a challenge and enrich adds the token', async () => {
    await expect(
      stepUpPlugin.onRestFailure!(request(), restError(403, challenge()) as any)
    ).resolves.toBe('retry');
    const ctx = request();
    stepUpPlugin.enrich!(ctx);
    expect(ctx.headers).toEqual({ 'net.netflix.stepup.authentication': 'test-token' });
    expect(requestStepUp).toHaveBeenCalledWith(challenge());
  });

  it('onStompFailure returns undefined for a failure with no body', async () => {
    await expect(stepUpPlugin.onStompFailure!(request(), null)).resolves.toBeUndefined();
    expect(requestStepUp).not.toHaveBeenCalled();
  });

  it('onStompFailure returns undefined for another error code', async () => {
    await expect(
      stepUpPlugin.onStompFailure!(request(), { errorCode: 'ELASTIC_WORKER_NOT_READY' })
    ).resolves.toBeUndefined();
    expect(requestStepUp).not.toHaveBeenCalled();
  });

  it('onStompFailure passes details to the step-up flow', async () => {
    const body = { errorCode: 'ACCESS_DENIED_STEPUP', details: challenge() };
    await expect(stepUpPlugin.onStompFailure!(request(), body)).resolves.toBe('retry');
    expect(requestStepUp).toHaveBeenCalledWith(body.details);
  });

  it('a cancelled confirmation rejects and leaves no token held', async () => {
    vi.mocked(requestStepUp).mockRejectedValue(new Error('cancelled'));
    await expect(
      stepUpPlugin.onRestFailure!(request(), restError(403, challenge()) as any)
    ).rejects.toThrow('cancelled');
    const ctx = request();
    stepUpPlugin.enrich!(ctx);
    expect(ctx.headers).toEqual({});
  });

  it('discards the held token before handling a new challenge', async () => {
    await stepUpPlugin.onRestFailure!(request(), restError(403, challenge()) as any);
    vi.mocked(requestStepUp).mockRejectedValue(new Error('cancelled'));
    await expect(
      stepUpPlugin.onRestFailure!(request(), restError(403, challenge()) as any)
    ).rejects.toThrow('cancelled');
    const ctx = request();
    stepUpPlugin.enrich!(ctx);
    expect(ctx.headers).toEqual({});
  });
});
