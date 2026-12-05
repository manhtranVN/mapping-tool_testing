import type { NextConfig } from "next";

const API_DEST = process.env.NEXT_PUBLIC_API_BASE || "http://backend:5000";
const DEFAULT_DEV_ORIGINS = ["*.ngrok-free.dev", "*.ngrok-free.app", "*.ngrok.app"];

const configuredDevOrigins = (process.env.NEXT_ALLOWED_DEV_ORIGINS || "")
  .split(",")
  .map((origin) =>
    origin
      .trim()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, ""),
  )
  .filter(Boolean);

const nextConfig: NextConfig = {
  allowedDevOrigins: Array.from(new Set([...DEFAULT_DEV_ORIGINS, ...configuredDevOrigins])),
  async rewrites() {
    return [
      {
        source: "/scan-profiles",
        destination: `${API_DEST}/scan-profiles`,
      },
      {
        source: "/scan-profiles/:path*",
        destination: `${API_DEST}/scan-profiles/:path*`,
      },
      {
        source: "/overview",
        destination: `${API_DEST}/overview`,
      },
      {
        source: "/threat/:path*",
        destination: `${API_DEST}/threat/:path*`,
      },
      {
        source: "/scan/:path*",
        destination: `${API_DEST}/scan/:path*`,
      },
      {
        source: "/scan-runs/:path*",
        destination: `${API_DEST}/scan-runs/:path*`,
      },
    ];
  },
};

export default nextConfig;
