import type { NextConfig } from "next";

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
];

const nextConfig: NextConfig = {
  // Playwright must not be bundled; it is loaded at runtime on the server only.
  serverExternalPackages: ["playwright-core", "@sparticuz/chromium"],
  // Ship the packed serverless Chromium with the scan function.
  outputFileTracingIncludes: { "/api/scans": ["./node_modules/@sparticuz/chromium/bin/**"] },
  poweredByHeader: false,
  async redirects() {
    // Reports used to live at /scan/…; keep old links working.
    return [{ source: "/scan/:path*", destination: "/dashboard/scan/:path*", permanent: true }];
  },
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
