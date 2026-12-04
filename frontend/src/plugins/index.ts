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
// An integrator registers adapters here by importing them. A later build step replaces this file.
// This module runs before Pinia is installed, so an adapter must only register itself here.
import '@/plugins/netflix/feature-policy';
import '@/plugins/netflix/step-up';
