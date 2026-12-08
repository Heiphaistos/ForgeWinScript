// @ts-check
import { defineConfig } from "astro/config";

export default defineConfig({
  i18n: {
    locales: ["en", "ru", "tr", "it", "ko", "es", "pt", "fr", "vi", "sv", "de", "hu", "zh-CN"],
    defaultLocale: "en",
  },
  // Never inline scripts into the HTML: the CSP (tauri.conf.json) allows only script-src 'self'.
  vite: { build: { assetsInlineLimit: 0 } },
});
