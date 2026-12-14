import { defineConfig, devices } from "@playwright/test";

const widths = [
  { name: "w320", width: 320, height: 640 },
  { name: "w375", width: 375, height: 812 },
  { name: "w768", width: 768, height: 1024 },
  { name: "w1024", width: 1024, height: 768 },
  { name: "w1280", width: 1280, height: 800 },
];

export default defineConfig({
  testDir: "tests",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL: "http://127.0.0.1:8080",
    ...devices["Desktop Chrome"],
  },
  webServer: {
    command: "npm run dev",
    url: "http://127.0.0.1:8080",
    reuseExistingServer: true,
    timeout: 120_000,
  },
  projects: widths.map((item) => ({
    name: item.name,
    use: { viewport: { width: item.width, height: item.height } },
  })),
});
