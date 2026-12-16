import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite"; // Import the new Tailwind CSS Vite plugin
import { diditApi } from "./server/didit/vitePlugin.mjs";

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => ({
  base: '',
  plugins: [
    react(),
    tailwindcss(), // Add the Tailwind CSS Vite plugin
    // Didit routes (/api/...); secrets come from the environment or an untracked .env.local
    diditApi({ ...loadEnv(mode, process.cwd(), ''), ...process.env }),
  ],
  ssr: {
    noExternal: ['@tailwindcss/vite']
  },
  test: {
    globals: true,
    environment: 'jsdom',
  },
}))
