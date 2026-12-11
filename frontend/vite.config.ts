import react from "@vitejs/plugin-react";
import { loadEnv } from "vite";
import { defineConfig } from "vitest/config";

// /api -> API de Sakina (port 8000) : connexion, incidents, graphe.
// /soc -> API du workflow de Maroua (port 8001) : analyse IA et décision. Le jeton est ajouté ICI,
// côté serveur de développement : il ne passe jamais par le navigateur.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  const socToken = env.CYBERSOC_API_TOKEN || "demo-maroua"; // jeton de démonstration du contrat
  return {
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        "/api": {
          target: "http://127.0.0.1:8000",
          changeOrigin: true,
          rewrite: (path: string) => path.replace(/^\/api/, ""),
        },
        "/soc": {
          target: "http://127.0.0.1:8001",
          changeOrigin: true,
          rewrite: (path: string) => path.replace(/^\/soc/, ""),
          headers: { Authorization: `Bearer ${socToken}` },
        },
      },
    },
    test: { environment: "jsdom", globals: true, setupFiles: "./src/setupTests.ts" },
  };
});
