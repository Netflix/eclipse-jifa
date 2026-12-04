import { describe, expect, it, vi } from 'vitest';
import { ElMessageBox } from 'element-plus';
import { stepUpPlugin } from '@/plugins/netflix/step-up';
import type { RequestContext } from '@/plugins/request-plugin';

vi.mock('element-plus', () => ({ ElMessageBox: { confirm: vi.fn().mockResolvedValue('confirm') } }));

const request = () => ({ transport: 'rest', headers: {} }) as RequestContext;

describe('the packaged step-up provider', () => {
  it('uses the Stairmaster popup and retries without putting the token in the JIFA URL', async () => {
    const popup = vi.spyOn(window, 'open').mockReturnValue(null);
    const beforeUrl = window.location.href;
    const context = {
      environment: 'test', origin: window.location.origin, scopes: ['instanceId:i-123'], maxLifetime: 5400
    };
    const error = { isAxiosError: true, response: {
      status: 403, data: { errorCode: 'ACCESS_DENIED_STEPUP', stepUpContext: context }
    } };
    const verdict = stepUpPlugin.onRestFailure!(request(), error as any);
    await vi.waitFor(() => expect(popup).toHaveBeenCalledTimes(1));
    expect(ElMessageBox.confirm).toHaveBeenCalledTimes(1);
    const popupUrl = new URL(String(popup.mock.calls[0][0]));
    expect(popupUrl.origin).toBe('https://stairmaster.test.netflix.net');
    expect(popupUrl.searchParams.get('scopes')).toBe('instanceId:i-123');
    expect(popupUrl.searchParams.has('token')).toBe(false);
    window.dispatchEvent(new MessageEvent('message', {
      origin: 'https://foreign.invalid', data: { type: 'STEP_UP_COMPLETE', token: 'foreign-token' }
    }));
    await Promise.resolve();
    window.dispatchEvent(new MessageEvent('message', {
      origin: 'https://stairmaster.test.netflix.net', data: { type: 'STEP_UP_COMPLETE', token: 'test-token' }
    }));
    await expect(verdict).resolves.toBe('retry');
    const ctx = request();
    stepUpPlugin.enrich!(ctx);
    expect(ctx.headers).toEqual({ 'net.netflix.stepup.authentication': 'test-token' });
    expect(window.location.href).toBe(beforeUrl);
    popup.mockRestore();
  });
});
