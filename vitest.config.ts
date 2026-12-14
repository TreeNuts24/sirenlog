import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/lib/siren/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/lib/siren/**/*.ts"],
      exclude: ["src/lib/siren/**/*.test.ts", "src/lib/siren/**/*.fixture.ts", "src/lib/siren/detect.worker.ts"],
      thresholds: { lines: 90, functions: 90, statements: 90, branches: 75 },
    },
  },
});
