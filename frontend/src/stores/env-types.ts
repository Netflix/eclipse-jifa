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
// The handshake payload types live in a leaf module so the plugin seam stays
// free of application imports. An integrator can type-check an adapter against
// the seam without pulling in the whole frontend.
export interface User {
  name: string;
  admin: boolean;
}

export interface PublicKey {
  pkcs8: string;
  ssh2: string;
}

export interface HandshakeResponse {
  serverRole: string;
  allowLogin: boolean;
  allowAnonymousAccess: boolean;
  allowRegistration: boolean;
  publicKey: PublicKey;
  oauth2LoginLinks: object;
  user?: User;
  disabledFileTransferMethods: [];
  disabledFeatures?: string[];
  maxFileSize: number;
}
