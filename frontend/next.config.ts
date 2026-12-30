import type { NextConfig } from "next";
import path from "node:path";

const config: NextConfig = {
  // Set by the Dockerfile; "next start" does not support a standalone build.
  output: process.env.CHAINWARD_STANDALONE ? "standalone" : undefined,
  turbopack: { root: path.resolve(__dirname) },
  devIndicators: false,
  // Compression would buffer the server-sent event stream.
  compress: false,
  experimental: { proxyTimeout: 180_000 },
  headers: async () => [{
    source: "/:path*",
    headers: [
      { key: "X-Frame-Options", value: "DENY" },
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "Referrer-Policy", value: "no-referrer" },
      { key: "Strict-Transport-Security", value: "max-age=31536000" },
      // Next.js injects inline scripts, so those stay allowed. Nothing may be loaded from, or sent to, another origin.
      { key: "Content-Security-Policy", value: `default-src 'self'; script-src 'self' 'unsafe-inline'${process.env.NODE_ENV === "development" ? " 'unsafe-eval'" : ""}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` },
    ],
  }],
};

export default config;
