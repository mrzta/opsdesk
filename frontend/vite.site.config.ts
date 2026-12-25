// The website on a computer: the Windows app's screens (frontend/desktop), served by Flask at /static/app/desk/.
import type { Plugin } from "postcss";
import { defineConfig } from "vite";
import app from "./vite.desktop.config";

/** The program uses Windows' own fonts; a browser may be on anything, so the website brings its own. */
const fonts: Plugin = {
  postcssPlugin: "site-fonts",
  Declaration(d) {
    if (/^font/.test(d.prop) && !/Geist/.test(d.value)) {
      const value = d.value.replace(/"(Bahnschrift|Segoe UI Variable)"/g, "Geist");
      if (value !== d.value) d.value = value;
    }
  },
};

export default defineConfig({
  ...app,
  css: { postcss: { plugins: [...(app.css!.postcss as { plugins: Plugin[] }).plugins, fonts] } },
  base: "/static/app/desk/",
  build: { ...app.build, outDir: "../../static/app/desk", rollupOptions: { input: "desktop/site.html" } },
});
