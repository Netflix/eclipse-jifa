import { describe, expect, it, vi } from 'vitest';
import { ElMessageBox } from 'element-plus';
import { withRestStepUp } from '@/support/step-up';

vi.mock('element-plus', () => ({ ElMessageBox: { confirm: vi.fn().mockResolvedValue('confirm') } }));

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
    const operation = vi.fn().mockRejectedValueOnce(error).mockResolvedValue('ok');
    const onSuccess = vi.fn();
    const result = withRestStepUp(operation, null, onSuccess);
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
    expect(operation).toHaveBeenCalledTimes(1);
    window.dispatchEvent(new MessageEvent('message', {
      origin: 'https://stairmaster.test.netflix.net', data: { type: 'STEP_UP_COMPLETE', token: 'test-token' }
    }));
    await expect(result).resolves.toBe('ok');
    expect(operation.mock.calls).toEqual([[null], ['test-token']]);
    expect(onSuccess).toHaveBeenCalledWith('test-token');
    expect(window.location.href).toBe(beforeUrl);
    popup.mockRestore();
  });
});
