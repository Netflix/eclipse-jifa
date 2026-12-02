import { ElMessageBox } from 'element-plus';
import axios from 'axios';
import { performStepUp } from '@/support/step-up-provider';

export interface StepUpContext {
  environment: string;
  origin: string;
  scopes: string[];
  maxLifetime?: number;
}

const pending = new Map<string, Promise<string>>();
let confirmationQueue: Promise<void> = Promise.resolve();

/** Retry one REST request after a structured step-up challenge. */
export async function withRestStepUp<T>(
  operation: (token: string | null) => Promise<T>,
  token: string | null,
  onSuccess: (token: string) => void
): Promise<T> {
  try {
    return await operation(token);
  } catch (error) {
    if (!axios.isAxiosError(error) || error.response?.status !== 403
        || error.response.data?.errorCode !== 'ACCESS_DENIED_STEPUP') throw error;
    const nextToken = await requestStepUp(error.response.data);
    const result = await operation(nextToken);
    onSuccess(nextToken);
    return result;
  }
}

/** Check the challenge before handing it to the host's step-up provider. */
export function stepUpContext(problem: any): StepUpContext | null {
  const context = problem?.stepUpContext;
  if (!context || typeof context.environment !== 'string'
      || !/^[a-z0-9-]+$/.test(context.environment)
      || context.origin !== window.location.origin
      || !Array.isArray(context.scopes) || context.scopes.length === 0
      || !context.scopes.every((scope: unknown) => typeof scope === 'string' && scope.length > 0)
      || (context.maxLifetime !== undefined
          && (typeof context.maxLifetime !== 'number' || !Number.isFinite(context.maxLifetime) || context.maxLifetime <= 0))) {
    return null;
  }
  return {
    environment: context.environment,
    origin: context.origin,
    scopes: [...context.scopes],
    ...(context.maxLifetime === undefined ? {} : { maxLifetime: context.maxLifetime })
  };
}

/** Ask once for concurrent requests with the same challenge. */
export function requestStepUp(problem: any): Promise<string> {
  const context = stepUpContext(problem);
  if (!context) return Promise.reject(new Error('Invalid step-up challenge.'));
  const key = JSON.stringify(context);
  const existing = pending.get(key);
  if (existing) return existing;

  const request = confirmationQueue.then(() => ElMessageBox.confirm(
    'Confirm your identity to continue.', 'Authentication required', {
      confirmButtonText: 'Continue',
      cancelButtonText: 'Cancel',
      type: 'warning'
    }
  )).then(() => performStepUp(context)).then(token => {
    if (!token) throw new Error('Step-up authentication did not return a token.');
    return token;
  }).finally(() => pending.delete(key));
  confirmationQueue = request.then(() => undefined, () => undefined);
  pending.set(key, request);
  return request;
}
