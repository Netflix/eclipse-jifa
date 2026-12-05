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
import {fileURLToPath, URL} from 'node:url'

import {defineConfig} from 'vite'
import {dirname, resolve} from 'node:path'
import vue from '@vitejs/plugin-vue'
import vueJsx from '@vitejs/plugin-vue-jsx'
import AutoImport from 'unplugin-auto-import/vite'
import Components from 'unplugin-vue-components/vite'
import {ElementPlusResolver} from 'unplugin-vue-components/resolvers'

// An integrator points JIFA_PLUGINS_ENTRY at a module that registers request plugins.
// The path may sit outside this directory, so the build also reads that directory.
const defaultPluginsEntry = fileURLToPath(new URL('./src/plugins/no-plugins.ts', import.meta.url))
const pluginsEntry = process.env.JIFA_PLUGINS_ENTRY
  ? resolve(process.env.JIFA_PLUGINS_ENTRY)
  : defaultPluginsEntry

export default defineConfig({
  plugins: [
    vue({
      template: {
        compilerOptions: {
          isCustomElement: (tag) => ['flame-graph'].includes(tag),
        }
      }
    }),
    vueJsx(),
    AutoImport({
      imports: [
        'vue'
      ],
      resolvers: [ElementPlusResolver()],
    }),
    Components({
      resolvers: [ElementPlusResolver()],
      dirs: []
    }),
  ],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
      '@plugins-entry': pluginsEntry
    },
    // An external plugin entry brings its own node_modules, so keep one copy of the shared deps.
    dedupe: ['vue', 'pinia', 'vue-router', 'axios', 'element-plus', '@stomp/stompjs']
  },
  server: {
    port: 8089,
    fs: {
      allow: [fileURLToPath(new URL('./', import.meta.url)), dirname(pluginsEntry)]
    },
    proxy: {
      '/jifa-api': {
        target: 'http://localhost:8102',
      },
      '/oauth2': {
        target: 'http://localhost:8102',
      },
      '/login': {
        target: 'http://localhost:8102',
      },
      '/jifa-stomp': {
        target: 'ws://localhost:8102',
        ws: true
      }
    }
  },
  build: {
    chunkSizeWarningLimit: 10240
  }
})
