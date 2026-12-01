import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  // Self-contained server bundle for the Phase 7 Docker image.
  output: "standalone",
  poweredByHeader: false,
};

export default nextConfig;
