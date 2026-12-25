// Built files go to ../static/app and are served by Flask at /static/app/ (CSP: 'self' only).
import preact from "@preact/preset-vite";
import { defineConfig } from "vite";
import { full_name } from "../desktop/brand/brand.json";

export default defineConfig({
  plugins: [preact(), { name: "app-name", transformIndexHtml: (html) => html.replace("%APP_NAME%", full_name) }],
  base: "/static/app/",
  build: {
    outDir: "../static/app",
    emptyOutDir: true,
    modulePreload: { polyfill: false }, // the polyfill is an inline script, which the CSP refuses
    assetsInlineLimit: 0, // no data: URLs for fonts or scripts
    sourcemap: false,
  },
});
