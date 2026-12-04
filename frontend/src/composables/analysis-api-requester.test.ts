import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  publish: vi.fn(),
  post: vi.fn(),
  notification: vi.fn(),
  onMessage: null as null | ((message: any) => void),
  plugins: [] as any[],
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
vi.mock('axios', () => ({ default: { post: mocks.post } }));
vi.mock('@/plugins/request-plugin', () => ({ requestPlugins: () => mocks.plugins }));
vi.mock('@/stores/env', () => ({ useEnv: () => ({ token: null }) }));
vi.mock('@/stores/analysis', () => ({
  useAnalysisStore: () => ({ fileType: { namespace: 'heap-dump' }, target: 'dump' })
}));
vi.mock('@/support/utils', () => ({ showErrorNotification: mocks.notification }));

let useAnalysisApiRequester: typeof import('@/composables/analysis-api-requester').useAnalysisApiRequester;
let byAxios: typeof import('@/composables/analysis-api-requester').byAxios;

function reply(requestId: string, success: boolean, body: unknown) {
  mocks.onMessage!({
    headers: { 'request-id': requestId, 'response-success': String(success) },
    body: JSON.stringify(body)
  });
}

async function requester() {
  return useAnalysisApiRequester().requestWithTarget('api', { namespace: 'heap-dump' } as any, 'dump');
}

async function axiosRequester() {
  return new Promise<any>(byAxios);
}

beforeEach(async () => {
  vi.resetModules();
  vi.clearAllMocks();
  mocks.onMessage = null;
  mocks.plugins = [];
  mocks.nextId = 0;
  ({ useAnalysisApiRequester, byAxios } = await import('@/composables/analysis-api-requester'));
});

afterEach(() => {
  vi.useRealTimers();
});

describe('analysis request plugins', () => {
  it('resolves a successful STOMP request without a plugin', async () => {
    const result = requester();
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const requestId = mocks.publish.mock.calls[0][0].headers['request-id'];
    reply(requestId, true, { value: 1 });

    await expect(result).resolves.toEqual({ value: 1 });
  });

  it('keeps the STOMP failure path unchanged without a plugin', async () => {
    const result = requester();
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const error = { errorCode: 'FAILED', message: 'failed' };
    reply(mocks.publish.mock.calls[0][0].headers['request-id'], false, error);

    await expect(result).rejects.toEqual(error);
    expect(mocks.notification).toHaveBeenCalledWith('FAILED', 'failed');
  });

  it('adds enriched headers to the first STOMP publish', async () => {
    mocks.plugins = [{ enrich: (ctx: any) => { ctx.headers.authorization = 'credential'; } }];

    const result = requester();
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const published = mocks.publish.mock.calls[0][0];
    expect(published.headers.authorization).toBe('credential');
    reply(published.headers['request-id'], true, { value: 1 });

    await expect(result).resolves.toEqual({ value: 1 });
  });

  it('republishes once with the same request id after a retry verdict', async () => {
    const onStompFailure = vi.fn().mockResolvedValue('retry');
    mocks.plugins = [{ enrich: (ctx: any) => { ctx.headers.authorization = 'credential'; }, onStompFailure }];

    const result = requester();
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const first = mocks.publish.mock.calls[0][0];
    reply(first.headers['request-id'], false, { errorCode: 'DENIED' });
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(2));
    const second = mocks.publish.mock.calls[1][0];
    expect(second.headers['request-id']).toBe(first.headers['request-id']);
    expect(onStompFailure).toHaveBeenCalledTimes(1);
    reply(first.headers['request-id'], true, { value: 1 });

    await expect(result).resolves.toEqual({ value: 1 });
  });

  it('uses the core failure path when a plugin declines', async () => {
    const onStompFailure = vi.fn().mockResolvedValue(undefined);
    mocks.plugins = [{ onStompFailure }];
    const result = requester();
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const error = { errorCode: 'DENIED', message: 'denied' };
    reply(mocks.publish.mock.calls[0][0].headers['request-id'], false, error);

    await expect(result).rejects.toEqual(error);
    expect(onStompFailure).toHaveBeenCalledTimes(1);
    expect(mocks.notification).toHaveBeenCalledWith('DENIED', 'denied');
  });

  it('does not consult plugins after a retried request fails', async () => {
    const onStompFailure = vi.fn().mockResolvedValue('retry');
    mocks.plugins = [{ onStompFailure }];
    const result = requester();
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(1));
    const requestId = mocks.publish.mock.calls[0][0].headers['request-id'];
    reply(requestId, false, { errorCode: 'DENIED' });
    await vi.waitFor(() => expect(mocks.publish).toHaveBeenCalledTimes(2));
    const error = { errorCode: 'DENIED', message: 'still denied' };
    reply(requestId, false, error);

    await expect(result).rejects.toEqual(error);
    expect(onStompFailure).toHaveBeenCalledTimes(1);
  });

  it('retries an unavailable worker without consulting plugins', async () => {
    vi.useFakeTimers();
    const onStompFailure = vi.fn();
    mocks.plugins = [{ onStompFailure }];
    const result = requester();
    await vi.advanceTimersByTimeAsync(0);
    const requestId = mocks.publish.mock.calls[0][0].headers['request-id'];
    reply(requestId, false, { errorCode: 'ELASTIC_WORKER_NOT_READY' });
    await vi.advanceTimersByTimeAsync(2000);

    expect(mocks.publish).toHaveBeenCalledTimes(2);
    expect(onStompFailure).not.toHaveBeenCalled();
    reply(requestId, true, { value: 1 });
    await expect(result).resolves.toEqual({ value: 1 });
  });

  it('enriches and retries REST requests once', async () => {
    const onRestFailure = vi.fn().mockResolvedValue('retry');
    mocks.plugins = [{ enrich: (ctx: any) => { ctx.headers.authorization = 'credential'; }, onRestFailure }];
    mocks.post.mockRejectedValueOnce(new Error('denied')).mockResolvedValueOnce({ data: { value: 1 } });
    const client = await axiosRequester();

    await expect(client.request('heap-dump', 'api', 'dump')).resolves.toEqual({ value: 1 });
    expect(mocks.post).toHaveBeenCalledTimes(2);
    expect(mocks.post.mock.calls[0][2].headers.authorization).toBe('credential');
    expect(mocks.post.mock.calls[1][2].headers['X-Request-ID'])
      .toBe(mocks.post.mock.calls[0][2].headers['X-Request-ID']);
    expect(onRestFailure).toHaveBeenCalledTimes(1);
  });
});
