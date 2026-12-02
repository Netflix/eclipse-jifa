/** The host replaces this module when it supports step-up authentication. */
export async function performStepUp(_context: {
  environment: string;
  origin: string;
  scopes: string[];
  maxLifetime?: number;
}): Promise<string> {
  throw new Error('Step-up authentication is not available.');
}
