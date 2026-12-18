import type { NextConfig } from "next";

// The browser only ever talks to this origin. /api is proxied to the Go
// API, so session cookies are first-party and no CORS is needed. API_URL
// is read at build time on the server only; it never reaches the browser.
const apiURL = process.env.API_URL ?? "http://localhost:8080";

const production = process.env.NODE_ENV === "production";

// Next.js inlines a small bootstrap script, hence 'unsafe-inline' for
// scripts in production; development also needs 'unsafe-eval'.
const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${production ? "" : " 'unsafe-eval'"}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://avatars.githubusercontent.com",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "form-action 'self' https://github.com" + (production ? "" : " http://localhost:8090"),
  "base-uri 'self'",
].join("; ");

const config: NextConfig = {
  // The container image runs the standalone server (cloud/web/Dockerfile).
  output: process.env.BUILD_STANDALONE ? "standalone" : undefined,
  poweredByHeader: false,
  reactStrictMode: true,
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${apiURL}/api/:path*` }];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Content-Security-Policy", value: csp },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
};

export default config;
