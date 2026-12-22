import { defineConfig } from "cf/config";

export default defineConfig(async ({ mode }) => {
  if (!mode || !/^(?:(?:classcheck|insure)-)?(?:staging|production)$/.test(mode)) {
    throw new Error("Select a managed Nathan authentication profile with --mode");
  }

  const profile = new URL(`./.nathan/cf/${mode}/cloudflare.config.ts`, import.meta.url);
  const { default: config } = await import(profile.href);

  return config;
});
