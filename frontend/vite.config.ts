import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard talks to the FastAPI service through /api, proxied in dev so
// there is no CORS and no hard-coded port in the source.
// Override the target with VITE_API_PROXY (e.g. 8000 for Sakina's instance).
const target = process.env.VITE_API_PROXY ?? "http://127.0.0.1:8001";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target,
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ""),
      },
    },
  },
});
