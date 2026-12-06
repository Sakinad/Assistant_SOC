import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Le navigateur appelle /api/... ; Vite relaie vers l'API FastAPI de Sakina (port 8000).
// Cela évite le problème de CORS sans rien modifier côté API.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ""),
      },
    },
  },
  test: { environment: "jsdom", globals: true, setupFiles: "./src/setupTests.js" },
});
