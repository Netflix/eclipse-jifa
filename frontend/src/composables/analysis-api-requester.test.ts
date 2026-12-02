import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  publish: vi.fn(),
  requestStepUp: vi.fn(),
  setStepUpToken: vi.fn(),
  notification: vi.fn(),
  onMessage: null as null | ((message: any) => void),
  nextId: 0
}));

vi.mock('@stomp/stompjs', () => ({
  Client: class {
    connectHeaders: Record<string, string> = {};
    onConnect = () => {};
    subscribe(_destination: string, callback: (message: any) => void) { mocks.onMessage = callback; }
    watchForReceipt(_receipt: string, callback: () => void) { callback(); }
    activate() { this.onConnect(); }
    publish(params: any) { mocks.publish(params); }
    deactivate() {}
  }
}));
vi.mock('uuid', () => ({ v4: () => `request-${++mocks.nextId}` }));
vi.mock('@/stores/env', () => ({ useEnv: () => ({ token: null }) }));
vi.mock('@/stores/analysis', () => ({
  useAnalysisStore: () => ({ stepUpToken: null, setStepUpToken: mocks.setStepUpToken })
}));
vi.mock('@/support/utils', () => ({ showErrorNotification: mocks.notification }));
vi.mock('@/support/step-up', () => ({ requestStepUp: mocks.requestStepUp, withRestStepUp: vi.fn() }));

import { useAnalysisApiRequester } from '@/composables/analysis-api-requester';

const problem = { stepUpContext: { environment: 'test', origin: 'http://localhost', scopes: ['instanceId:i-123'] } };

function reply(requestId: string, success: boolean, body: unknown) {
  mocks.onMessage!({
    headers: { 'request-id': requestId, 'response-success': String(success) },
    body: JSON.stringify(body)
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.requestStepUp.mockResolvedValue('test-token');
});

describe('STOMP step-up', () => {
  it('retries the challenged message and retains the token only after success', async () => {
    const result = useAnalysisApiRequester().requestWithTarget('api', { namespace: 'heap-dump' } as any, 'dump');
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const requestId = mocks.publish.mock.calls[0][0].headers['request-id'];
    reply(requestId, false, { errorCode: 'ACCESS_DENIED_STEPUP', details: problem });
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(2));
    expect(mocks.requestStepUp).toHaveBeenCalledWith(problem);
    expect(mocks.publish.mock.calls[1][0].headers['net.netflix.stepup.authentication']).toBe('test-token');
    expect(mocks.setStepUpToken).not.toHaveBeenCalled();
    reply(requestId, true, { value: 1 });
    await expect(result).resolves.toEqual({ value: 1 });
    expect(mocks.setStepUpToken).toHaveBeenCalledWith('test-token');
  });

  it('does not prompt again after a rejected token', async () => {
    const result = useAnalysisApiRequester().requestWithTarget('api', { namespace: 'heap-dump' } as any, 'dump');
    const assertion = expect(result).rejects.toMatchObject({ errorCode: 'ACCESS_DENIED_STEPUP' });
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const requestId = mocks.publish.mock.calls[0][0].headers['request-id'];
    const challenge = { errorCode: 'ACCESS_DENIED_STEPUP', message: 'challenge', details: problem };
    reply(requestId, false, challenge);
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(2));
    reply(requestId, false, challenge);
    await assertion;
    expect(mocks.requestStepUp).toHaveBeenCalledTimes(1);
    expect(mocks.setStepUpToken).not.toHaveBeenCalled();
  });

  it('does not retry after cancellation', async () => {
    mocks.requestStepUp.mockRejectedValue(new Error('cancelled'));
    const result = useAnalysisApiRequester().requestWithTarget('api', { namespace: 'heap-dump' } as any, 'dump');
    const assertion = expect(result).rejects.toThrow('cancelled');
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const requestId = mocks.publish.mock.calls[0][0].headers['request-id'];
    reply(requestId, false, { errorCode: 'ACCESS_DENIED_STEPUP', details: problem });
    await assertion;
    expect(mocks.publish).toHaveBeenCalledTimes(1);
  });
});
