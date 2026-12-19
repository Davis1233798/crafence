import { defineConfig } from "vite";

export default defineConfig({
  publicDir: false,
  build: {
    outDir: "dist-worker",
    emptyOutDir: true,
    target: "es2022",
    lib: {
      entry: "src/worker.ts",
      formats: ["es"],
      fileName: () => "worker.js",
    },
    rollupOptions: {
      external: [],
    },
    minify: false,
  },
});
