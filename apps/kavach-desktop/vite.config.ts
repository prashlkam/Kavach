import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Tauri drives this dev server; the port is fixed because tauri.conf.json
// points `devUrl` at it.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
  build: {
    target: "es2021",
    // No sourcemaps in a bundle that sits next to decrypted secrets.
    sourcemap: false,
  },
});
