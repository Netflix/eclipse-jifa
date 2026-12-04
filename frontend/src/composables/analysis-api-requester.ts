/********************************************************************************
 * Copyright (c) 2023, 2024 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 ********************************************************************************/
import type { FileType } from '@/composables/file-types';
import { enrichContext, firstRetryVerdict, sendRest } from '@/plugins/pipeline';
import { requestPlugins } from '@/plugins/request-plugin';
import type { RequestContext } from '@/plugins/request-plugin';
import { useAnalysisStore } from '@/stores/analysis';
import { useEnv } from '@/stores/env';
import { showErrorNotification } from '@/support/utils';
import { Client } from '@stomp/stompjs';
import axios from 'axios';
// @ts-ignore
import { v4 as uuidv4 } from 'uuid';

interface Requester {
  request(namespace: string, api: string, target: string, parameters?: object): Promise<any>;

  close(): void;
}

interface ResRej {
  resolve: (value: any) => void;
  reject: (reason?: any) => void;
  params: {
    destination: string;
    headers: Record<string, string>;
    body: string;
  };
  ctx: RequestContext;
  retries: number;
  pluginRetryAttempted: boolean;
}

export function byAxios(resolve: (req: Requester) => void) {
  resolve({
    async request(namespace: string, api: string, target: string, parameters?: object): Promise<any> {
      const ctx: RequestContext = {
        transport: 'rest',
        url: '/jifa-api/analysis',
        namespace,
        api,
        target,
        headers: {
          'X-Request-ID': uuidv4()
        }
      };
      const post = () =>
        axios.post(ctx.url!, { namespace, api, target, parameters }, { headers: ctx.headers });

      return (await sendRest(ctx, post)).data;
    },

    close() {}
  });
}

function byStomp(resolve: (req: Requester) => void) {
  const resRejMap = new Map<string, ResRej>();

  const client = new Client({
    brokerURL: `${'https:' === location.protocol ? 'wss' : 'ws'}://${location.host}/jifa-stomp`,
    reconnectDelay: 5000
  });
  for (const plugin of requestPlugins()) {
    plugin.configureStomp?.(client);
  }

  let subscriptionReceipt = uuidv4();

  client.connectHeaders = {};
  const token = useEnv().token;
  if (token) {
    client.connectHeaders['jifa-token'] = token;
  }

  client.onConnect = () => {
    client.subscribe(
      '/ud/analysis',
      async (message) => {
        let requestId = message.headers['request-id'];

        if (resRejMap.has(requestId)) {
          let resRej = resRejMap.get(requestId) as ResRej;
          let success = message.headers['response-success'] === 'true';
          let data = message.body ? JSON.parse(message.body) : null;
          if (success) {
            resRejMap.delete(requestId);
            resRej.resolve(data);
          } else {
            if (data && data.hasOwnProperty('errorCode')) {
              if (data.errorCode === 'ELASTIC_WORKER_NOT_READY') {
                if (resRej.retries-- > 0) {
                  setTimeout(() => {
                    client.publish(resRej.params);
                  }, 2000);
                  return;
                }
              }
            }

            if (!resRej.pluginRetryAttempted
                && await firstRetryVerdict(plugin => plugin.onStompFailure?.(resRej.ctx, data))) {
              resRej.pluginRetryAttempted = true;
              // The request may have been abandoned while the plugin answered the failure.
              if (!resRejMap.has(requestId)) {
                return;
              }
              await enrichContext(resRej.ctx);
              client.publish(resRej.params);
              return;
            }

            resRejMap.delete(requestId);
            showErrorNotification(data?.errorCode, data?.message);
            resRej.reject(data);
          }
        }
      },
      {
        receipt: subscriptionReceipt
      }
    );

    client.watchForReceipt(subscriptionReceipt, () => {
      resolve({
        async request(namespace: string, api: string, target: string, parameters?: object): Promise<any> {
          const ctx: RequestContext = {
            transport: 'stomp',
            namespace,
            api,
            target,
            headers: {
              'request-id': uuidv4()
            }
          };
          const params = {
            destination: '/ad/analysis',
            headers: ctx.headers,
            body: JSON.stringify({
              namespace,
              api,
              target,
              parameters
            })
          };

          await enrichContext(ctx);
          const requestId = ctx.headers['request-id'];
          const p = new Promise<any>((resolve, reject) => {
            resRejMap.set(requestId, {
              resolve,
              reject,
              params,
              ctx,
              retries: 60,
              pluginRetryAttempted: false
            });
          });
          client.publish(params);
          return p;
        },

        close() {
          client.deactivate();
        }
      });
    });
  };

  client.activate();
}

let rp: Promise<Requester> | undefined;

function request(api: string, parameters?: object) {
  if (!rp) {
    rp = new Promise<Requester>(byStomp);
  }

  return rp.then((requester) => {
    const analysis = useAnalysisStore();
    return requester.request(
      (analysis.fileType as FileType).namespace,
      api,
      analysis.target,
      parameters
    );
  });
}

function requestWithTarget(api: string, type: FileType, target: string, parameters?: object) {
  if (!rp) {
    rp = new Promise<Requester>(byStomp);
  }

  return rp.then((requester) => {
    return requester.request(type.namespace, api, target, parameters);
  });
}

export const useAnalysisApiRequester = () => {
  return {
    request,
    requestWithTarget
  };
};
