import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: [
      { find: "@", replacement: path.resolve(__dirname, "./src") },
      // Exact alias: replace the transitive style-injecting scrollbar helper
      // with a CSP-safe implementation (constants subpath remains untouched).
      { find: /^react-remove-scroll-bar$/, replacement: path.resolve(__dirname, "./src/lib/removeScrollBar.ts") },
    ],
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:7778",
        changeOrigin: true,
        headers: { Origin: "http://127.0.0.1:7778" },
      },
    },
  },
});
