import { defineConfig } from "vite";
import solid from "vite-plugin-solid";

export default defineConfig({
  // Relative asset paths, so the same build works at a domain root (Tauri) and under a
  // sub-path such as https://<user>.github.io/<repo>/ (GitHub Pages).
  base: "./",
  plugins: [solid()],
  // Tauri's webviews are evergreen Chromium (Windows) and WebKit (macOS, Linux): no legacy output.
  build: { target: ["chrome120", "safari17"], modulePreload: { polyfill: false }, reportCompressedSize: false },
  worker: { format: "es" },
  server: { port: 5173, strictPort: true },
  clearScreen: false,
});
