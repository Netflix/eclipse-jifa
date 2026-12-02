import { performStepUp as performStairmasterStepUp } from '@netflix-internal/stairmaster-frontend';

export async function performStepUp(context: {
  environment: string;
  origin: string;
  scopes: string[];
  maxLifetime?: number;
}): Promise<string> {
  const result = await performStairmasterStepUp(context);
  if (!result.token) throw new Error('Step-up authentication did not return a token.');
  return result.token;
}
