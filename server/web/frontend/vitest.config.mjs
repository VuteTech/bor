// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Component tests: src/**/*.test.ts(x), run in jsdom. The webpack build
// does not read this file.
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/testSetup.ts"],
    css: false,
    // The shared UI package is built for bundlers, like the source here.
    server: { deps: { inline: [/@vutetech\/bor-platform-ui/] } },
  },
});
