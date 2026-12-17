import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// base "./": the pages live at <issuer>/ui/<page>, so relative asset URLs work under any
// issuer path. No inline scripts or styles are emitted, which the server's CSP requires.
export default defineConfig({
  base: "./",
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  server: {
    proxy: {
      // `npm run dev` against a local Gatehouse on :8080.
      "^/(api|theme|login|callback|account|authorize|logout|resume|device|device_authorization|token|userinfo|revoke|jwks\\.json|healthz|\\.well-known)": "http://localhost:8080",
    },
  },
});
