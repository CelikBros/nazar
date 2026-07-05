import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Node.js exposes process globally. / Node.js, process değişkenini global olarak sunar.
// @ts-expect-error process is a Node.js global / process bir Node.js globalidir
const host = process.env.TAURI_DEV_HOST;

// Vite configuration / Vite yapılandırması: https://vite.dev/config/
export default defineConfig(async () => ({
  plugins: [react()],

  // Tauri development settings / Tauri geliştirme ayarları
  // Keep Rust errors visible. / Rust hatalarını görünür tut.
  clearScreen: false,
  // Require the fixed Tauri port. / Sabit Tauri portunu zorunlu tut.
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      // Ignore Rust source changes here. / Rust kaynak değişikliklerini burada izleme.
      ignored: ["**/src-tauri/**"],
    },
  },
}));
