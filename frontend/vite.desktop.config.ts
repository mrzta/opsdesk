// The same page, packed inside the Windows and Android apps and served by them at /desktop/.
import { defineConfig } from "vite";
import app from "./vite.config";

export default defineConfig({
  ...app,
  root: "desktop",
  publicDir: "../public",
  base: "/desktop/",
  build: { ...app.build, outDir: "../../desktop/internal/desk/page/dist" },
});
