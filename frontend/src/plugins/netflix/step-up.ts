import axios from 'axios';
import type { AxiosError } from 'axios';
import { registerRequestPlugin } from '@/plugins/request-plugin';
import type { RequestContext, RequestPlugin } from '@/plugins/request-plugin';
import { requestStepUp } from '@/plugins/netflix/step-up-flow';

let token: string | null = null;

export const stepUpPlugin: RequestPlugin = {
  enrich(ctx: RequestContext) {
    if (token) ctx.headers['net.netflix.stepup.authentication'] = token;
  },

  async onRestFailure(_ctx: RequestContext, error: AxiosError) {
    if (!axios.isAxiosError(error) || error.response?.status !== 403
        || (error.response.data as any)?.errorCode !== 'ACCESS_DENIED_STEPUP') return undefined;
    token = null;
    token = await requestStepUp(error.response.data);
    return 'retry' as const;
  },

  async onStompFailure(_ctx: RequestContext, body: any) {
    // Core passes null when a failed message carries no body.
    if (body?.errorCode !== 'ACCESS_DENIED_STEPUP') return undefined;
    token = null;
    token = await requestStepUp(body.details);
    return 'retry' as const;
  }
};

registerRequestPlugin(stepUpPlugin);
