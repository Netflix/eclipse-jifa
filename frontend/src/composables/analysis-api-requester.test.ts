import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  publish: vi.fn(),
  post: vi.fn(),
  get: vi.fn(),
  request: vi.fn(),
  requestInterceptors: [] as any[],
  responseInterceptors: [] as any[],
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
vi.mock('axios', () => {
  const execute = async (method: string, url: string, data?: unknown, config: any = {}) => {
    let request = { ...config, method, url, data, headers: { ...(config.headers || {}) } };
    for (const interceptor of mocks.requestInterceptors) {
      request = await interceptor(request);
    }
    const transport = method === 'get' ? mocks.get : mocks.post;
    try {
      const response = await transport(request);
      let result = response;
      for (const interceptor of mocks.responseInterceptors) {
        result = await interceptor.fulfilled(result);
      }
      return result;
    } catch (error: any) {
      error.config ||= request;
      for (const interceptor of mocks.responseInterceptors) {
        try {
          return await interceptor.rejected(error);
        } catch (nextError) {
          error = nextError;
        }
      }
      throw error;
    }
  };
  const axios = {
    post: (url: string, data?: unknown, config?: any) => execute('post', url, data, config),
    get: (url: string, config?: any) => execute('get', url, undefined, config),
    request: (config: any) => execute(config.method || 'get', config.url, config.data, config),
    interceptors: {
      request: { use: (fulfilled: any) => { mocks.requestInterceptors.push(fulfilled); } },
      response: { use: (fulfilled: any, rejected: any) => {
        mocks.responseInterceptors.push({ fulfilled, rejected });
      } }
    }
  };
  return { default: axios };
});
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
  mocks.requestInterceptors.length = 0;
  mocks.responseInterceptors.length = 0;
  ({ useAnalysisApiRequester, byAxios } = await import('@/composables/analysis-api-requester'));
  const { installRestPipeline } = await import('@/plugins/pipeline');
  installRestPipeline();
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

  it('enriches REST requests before the first attempt', async () => {
    mocks.plugins = [{ enrich: (ctx: any) => { ctx.headers.authorization = 'credential'; } }];
    mocks.post.mockResolvedValueOnce({ data: { value: 1 } });
    const client = await axiosRequester();

    await expect(client.request('heap-dump', 'api', 'dump')).resolves.toEqual({ value: 1 });
    expect(mocks.post.mock.calls[0][0].headers.authorization).toBe('credential');
    expect(mocks.post.mock.calls[0][0].headers['X-Request-ID']).toMatch(/^request-/);
  });

  it('retries REST requests once and preserves the correlation id', async () => {
    const onRestFailure = vi.fn().mockResolvedValue('retry');
    mocks.plugins = [{ onRestFailure }];
    mocks.post.mockRejectedValueOnce(new Error('denied')).mockResolvedValueOnce({ data: { value: 1 } });
    const client = await axiosRequester();

    await expect(client.request('heap-dump', 'api', 'dump')).resolves.toEqual({ value: 1 });
    expect(mocks.post).toHaveBeenCalledTimes(2);
    expect(mocks.post.mock.calls[1][0].headers['X-Request-ID'])
      .toBe(mocks.post.mock.calls[0][0].headers['X-Request-ID']);
    expect(onRestFailure).toHaveBeenCalledTimes(1);
  });

  it('does not retry REST requests when plugins decline', async () => {
    const onRestFailure = vi.fn().mockResolvedValue(undefined);
    mocks.plugins = [{ onRestFailure }];
    mocks.post.mockRejectedValueOnce(new Error('denied'));
    const client = await axiosRequester();

    await expect(client.request('heap-dump', 'api', 'dump')).rejects.toThrow('denied');
    expect(mocks.post).toHaveBeenCalledTimes(1);
    expect(onRestFailure).toHaveBeenCalledTimes(1);
  });

  it('does not consult plugins after a retried REST request fails', async () => {
    const onRestFailure = vi.fn().mockResolvedValue('retry');
    mocks.plugins = [{ onRestFailure }];
    mocks.post.mockRejectedValue(new Error('still denied'));
    const client = await axiosRequester();

    await expect(client.request('heap-dump', 'api', 'dump')).rejects.toThrow('still denied');
    expect(mocks.post).toHaveBeenCalledTimes(2);
    expect(onRestFailure).toHaveBeenCalledTimes(1);
  });

  it('covers a bare REST request and lets a plugin recover it', async () => {
    const onRestFailure = vi.fn().mockResolvedValue('retry');
    mocks.plugins = [{ enrich: (ctx: any) => { ctx.headers.authorization = 'credential'; }, onRestFailure }];
    mocks.get.mockRejectedValueOnce(new Error('denied')).mockResolvedValueOnce({ data: { value: 1 } });

    await expect((await import('axios')).default.get('/jifa-api/files/x'))
      .resolves.toEqual({ data: { value: 1 } });
    expect(mocks.get.mock.calls[0][0].headers.authorization).toBe('credential');
    expect(onRestFailure).toHaveBeenCalledTimes(1);
  });

  it('does not notify for a REST failure recovered by a plugin', async () => {
    const onRestFailure = vi.fn().mockResolvedValue('retry');
    mocks.plugins = [{ onRestFailure }];
    mocks.post.mockRejectedValueOnce({ response: { status: 500, data: { errorCode: 'DENIED' } } })
      .mockResolvedValueOnce({ data: { value: 1 } });
    const notify = vi.fn((error: any) => Promise.reject(error));
    const axios = (await import('axios')).default as any;
    axios.interceptors.response.use((response: any) => response, notify);

    await expect(axios.post('/test')).resolves.toEqual({ data: { value: 1 } });
    expect(notify).not.toHaveBeenCalled();
  });
});
