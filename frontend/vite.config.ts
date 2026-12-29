// Built files go to ../static/app and are served at /static/app/ (CSP: 'self' only).
import preact from "@preact/preset-vite";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [preact()],
  base: "/static/app/",
  build: {
    outDir: "../static/app",
    emptyOutDir: true,
    modulePreload: { polyfill: false }, // the polyfill is an inline script, which the CSP refuses
    assetsInlineLimit: 0, // no data: URLs for fonts or scripts
    sourcemap: false,
  },
});
