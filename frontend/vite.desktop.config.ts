// The Windows app's screens (frontend/desktop), built into the program in desktop/.
import postcss, { type Plugin } from "postcss";
import preact from "@preact/preset-vite";
import { defineConfig } from "vite";
import brand from "../desktop/brand/brand.json" with { type: "json" };

/** The web interface's styles count only inside .web, so its pages and the app's own screens share one window. */
const web: Plugin = {
  postcssPlugin: "only-in-web",
  Once(root) {
    const file = root.source?.input.file ?? "";
    if (!/\/frontend\/src\/.*\.css$/.test(file)) return;
    if (/\/views\/proxmox\/(?!web\.css$)/.test(file)) return; // the app's own screen, which the web shares
    if (file.endsWith("/schemes-ui.css")) return; // the shared colour picker, used on both sides
    if (/\/(switcher|pick|pick-button|page-head)\.css$/.test(file)) return; // the machine switcher, the vault picker and the top of a page, used on both sides
    root.walkRules((rule) => {
      if (rule.parent?.type === "atrule" && /keyframes$/.test((rule.parent as { name?: string }).name ?? "")) return;
      rule.selectors = rule.selectors.map((one) => {
        const s = one.replace(/#root\b/g, ".main");
        if (s.startsWith("[data-mode")) return s.replace(/^(\[[^\]]*\])/, "$1 .web");
        const top = /^((?::root)+|html|body)(?![\w-])/.exec(s);
        if (!top) return `.web ${s}`;
        return ".web".repeat(top[1].split(":root").length - 1 || 1) + s.slice(top[1].length);
      });
    });
  },
};

export default defineConfig({
  css: { postcss: { plugins: [web] } },
  root: "desktop",
  plugins: [preact(), { name: "app-name", transformIndexHtml: (html: string) => html.replace("%APP_NAME%", brand.full_name) }],
  base: "/desktop/",
  build: {
    outDir: "../../desktop/internal/desk/page/dist",
    emptyOutDir: true,
    modulePreload: { polyfill: false }, // the polyfill is an inline script, which the CSP refuses
    assetsInlineLimit: 0, // no data: URLs
    sourcemap: false,
  },
});
