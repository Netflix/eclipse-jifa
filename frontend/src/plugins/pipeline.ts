/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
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
import { requestPlugins } from '@/plugins/request-plugin';
import type { RequestContext, RequestPlugin } from '@/plugins/request-plugin';
import axios, { type AxiosError, type AxiosRequestConfig, type InternalAxiosRequestConfig } from 'axios';
// @ts-ignore
import { v4 as uuidv4 } from 'uuid';

export async function enrichContext(ctx: RequestContext): Promise<void> {
  for (const plugin of requestPlugins()) {
    await plugin.enrich?.(ctx);
  }
}

const restRetryAttempted = Symbol('restRetryAttempted');

type RetryConfig = AxiosRequestConfig & {
  [restRetryAttempted]?: boolean;
};

function headersFromConfig(config: InternalAxiosRequestConfig): Record<string, string> {
  const headers = config.headers;
  const values = typeof headers?.toJSON === 'function' ? headers.toJSON() : headers;
  return { ...(values || {}) } as Record<string, string>;
}

function setRequestId(headers: Record<string, string>): void {
  if (!Object.keys(headers).some((key) => key.toLowerCase() === 'x-request-id')) {
    headers['X-Request-ID'] = uuidv4();
  }
}

function contextFor(config: InternalAxiosRequestConfig): RequestContext {
  const headers = headersFromConfig(config);
  setRequestId(headers);
  return {
    transport: 'rest',
    url: config.url,
    headers
  };
}

let restPipelineInstalled = false;

export function installRestPipeline(): void {
  if (restPipelineInstalled) {
    return;
  }
  restPipelineInstalled = true;

  axios.interceptors.request.use(async (config) => {
    const ctx = contextFor(config);
    await enrichContext(ctx);
    config.headers = ctx.headers as typeof config.headers;
    return config;
  });

  axios.interceptors.response.use(
    (response) => response,
    async (error: AxiosError) => {
      const config = error.config as RetryConfig | undefined;
      if (!config || config[restRetryAttempted]) {
        return Promise.reject(error);
      }

      const ctx = contextFor(config as InternalAxiosRequestConfig);
      if (!await firstRetryVerdict((plugin) => plugin.onRestFailure?.(ctx, error))) {
        return Promise.reject(error);
      }

      config[restRetryAttempted] = true;
      await enrichContext(ctx);
      config.headers = ctx.headers as typeof config.headers;
      return axios.request(config);
    }
  );
}

export async function firstRetryVerdict(
  requestVerdict: (plugin: RequestPlugin) => Promise<'retry' | void> | undefined
): Promise<boolean> {
  for (const plugin of requestPlugins()) {
    if (await requestVerdict(plugin) === 'retry') {
      return true;
    }
  }
  return false;
}
