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
import { registerRequestPlugin } from '@/plugins/request-plugin';

registerRequestPlugin({
  onHandshake(data) {
    data.disabledFeatures = Array.from(
      new Set([
        ...(data.disabledFeatures || []),
        'files.browse',
        'files.download',
        'analysis.settings',
        'heap-dump.leak-suspects',
        'heap-dump.direct-byte-buffers'
      ])
    );
  }
});
