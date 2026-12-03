// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies the admin API, so the console only ever talks to /api/v1 (same origin in production,
// where mdm-api serves the built files from MDM_CONSOLE_DIR).
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://127.0.0.1:8080", "/system": "http://127.0.0.1:8080" } },
  build: { outDir: "dist", sourcemap: true },
});
