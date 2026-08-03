import { resolve } from "node:path";
import { defineConfig } from "vite";

export default defineConfig({
  base: "/",
  build: {
    rollupOptions: {
      input: {
        main: resolve(import.meta.dirname, "index.html"),
        legal: resolve(import.meta.dirname, "legal.html"),
        privacy: resolve(import.meta.dirname, "privacy.html"),
        terms: resolve(import.meta.dirname, "terms.html"),
        orderConfirmation: resolve(import.meta.dirname, "order-confirmation.html"),
        subscription: resolve(import.meta.dirname, "subscription.html"),
        waitlistAction: resolve(import.meta.dirname, "waitlist-action.html"),
        under21: resolve(import.meta.dirname, "under-21.html"),
        operations: resolve(import.meta.dirname, "ops.html")
      }
    }
  }
});
