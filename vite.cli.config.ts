import { defineConfig } from "vite";
import { builtinModules } from "node:module";

const nodeBuiltins = new Set([
  ...builtinModules,
  ...builtinModules.map((m) => `node:${m}`),
]);

export default defineConfig({
  publicDir: false,
  build: {
    outDir: "cli",
    emptyOutDir: true,
    target: "node20",
    lib: {
      entry: "src/cli/main.ts",
      formats: ["es"],
      fileName: () => "crafence.mjs",
    },
    rollupOptions: {
      external: (id) => nodeBuiltins.has(id),
      output: {
        banner: "#!/usr/bin/env node",
      },
    },
    minify: false,
  },
});
