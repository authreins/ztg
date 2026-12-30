import path from "node:path";
import type { NextConfig } from "next";

const repoRoot = path.join(import.meta.dirname, "../..");

const config: NextConfig = {
  poweredByHeader: false,
  transpilePackages: ["@authreins/console"],
  // Allow Turbopack and standalone tracing to follow the local @authreins/console symlink in packages/console.
  turbopack: { root: repoRoot },
  outputFileTracingRoot: repoRoot,
  // For deploy/docker/Dockerfile.web: a folder with a server and only the modules it needs.
  output: "standalone",
  // The rules for coding agents are in the repository's own AGENTS.md.
  agentRules: false,
  experimental: { agentUpgrade: false },
  headers: async () => [
    {
      source: "/:path*",
      headers: [
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "Referrer-Policy", value: "same-origin" },
      ],
    },
  ],
};

export default config;
