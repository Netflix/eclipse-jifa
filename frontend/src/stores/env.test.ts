import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';

vi.mock('element-plus', () => ({ ElNotification: { error: vi.fn() } }));
vi.mock('@/stores/analysis', () => ({ useAnalysisStore: () => ({ leaveGuard: false }) }));
import { useEnv, type HandshakeResponse } from '@/stores/env';
import { kebabCase } from '@/support/utils';

function handshake(disabledFeatures?: string[]): HandshakeResponse {
  return {
    serverRole: 'MASTER',
    allowLogin: true,
    allowAnonymousAccess: true,
    allowRegistration: false,
    publicKey: { pkcs8: '', ssh2: '' },
    oauth2LoginLinks: {},
    disabledFileTransferMethods: [],
    disabledFeatures,
    maxFileSize: Infinity
  };
}

describe('environment feature policy', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  it('enables every feature when the handshake has no disabled list', () => {
    const env = useEnv();
    env.handleHandshakeData(handshake());

    expect(['one', 'two', 'three'].every((key) => !env.featureDisabled(key))).toBe(true);
  });

  it('disables a feature present in the handshake list', () => {
    const env = useEnv();
    env.handleHandshakeData(handshake(['two']));

    expect(env.featureDisabled('two')).toBe(true);
    expect(env.featureDisabled('one')).toBe(false);
  });
});

describe('kebabCase', () => {
  it('converts tab component names to kebab case', () => {
    expect(kebabCase('LeakSuspects')).toBe('leak-suspects');
    expect(kebabCase('DirectByteBuffers')).toBe('direct-byte-buffers');
  });
});
