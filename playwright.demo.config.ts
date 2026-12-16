import { defineConfig } from "@playwright/test";

// Records the README demo; see scripts/record-demo.sh. Not part of `npm run test:e2e`.
export default defineConfig({
  testDir: "./tests/demo",
  workers: 1,
  outputDir: "./test-results/demo",
  use: {
    baseURL: "http://127.0.0.1:1420",
    viewport: { width: 1100, height: 800 },
    colorScheme: "light",
    video: { mode: "on", size: { width: 1100, height: 800 } },
    launchOptions: {
      executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
    },
  },
  webServer: {
    command: "npm run dev",
    url: "http://127.0.0.1:1420",
    reuseExistingServer: !process.env.CI,
  },
});
