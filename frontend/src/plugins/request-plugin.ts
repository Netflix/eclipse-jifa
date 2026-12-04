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
import type { Client } from '@stomp/stompjs';
import type { AxiosError } from 'axios';
import type { HandshakeResponse } from '@/stores/env-types';

export interface RequestContext {
  transport: 'rest' | 'stomp';
  namespace?: string;
  api?: string;
  target?: string;
  url?: string;
  headers: Record<string, string>;
}

export interface RequestPlugin {
  enrich?(ctx: RequestContext): void | Promise<void>;
  onRestFailure?(ctx: RequestContext, error: AxiosError): Promise<'retry' | void>;
  onStompFailure?(ctx: RequestContext, body: any): Promise<'retry' | void>;
  configureStomp?(client: Client): void;
  onHandshake?(data: HandshakeResponse): void | Promise<void>;
}

const plugins: RequestPlugin[] = [];

export function registerRequestPlugin(plugin: RequestPlugin): void {
  plugins.push(plugin);
}

export function requestPlugins(): readonly RequestPlugin[] {
  return plugins;
}
