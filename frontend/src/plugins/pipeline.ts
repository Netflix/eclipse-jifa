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
import type { AxiosError } from 'axios';

export async function enrichContext(ctx: RequestContext): Promise<void> {
  for (const plugin of requestPlugins()) {
    await plugin.enrich?.(ctx);
  }
}

/** Send a REST request, and send it once more if a plugin answers its failure. */
export async function sendRest<T>(
  ctx: RequestContext,
  send: () => Promise<T>
): Promise<T> {
  await enrichContext(ctx);
  try {
    return await send();
  } catch (error) {
    if (await firstRetryVerdict((plugin) => plugin.onRestFailure?.(ctx, error as AxiosError))) {
      await enrichContext(ctx);
      return await send();
    }
    throw error;
  }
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
