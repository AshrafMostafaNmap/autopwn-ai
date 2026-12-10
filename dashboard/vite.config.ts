import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// `npm run dev` proxies the API (and its WebSockets) to a local team server;
// `npm run build` writes the app into the Python package, which serves it.
const server = process.env.AUTOPWN_SERVER ?? "https://127.0.0.1:8443";

export default defineConfig({
  plugins: [react()],
  build: { outDir: "../autopwn/server/web", emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 800 },
  server: { proxy: { "/api": { target: server, secure: false, ws: true, changeOrigin: true } } },
  test: { environment: "jsdom", include: ["src/**/*.test.ts", "src/**/*.test.tsx"] },
});
