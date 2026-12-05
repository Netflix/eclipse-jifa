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
// The default plugin entry. It registers nothing.
// An integrator sets JIFA_PLUGINS_ENTRY to a module that registers adapters instead.
// That module runs before Pinia is installed, so it must only register adapters.
export {};
