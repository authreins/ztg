export const presets = {
  stripe: { kind: "mcp", base_url: "https://mcp.stripe.com", profile: "stripe" },
  "stripe-api": { kind: "openapi", base_url: "https://api.stripe.com", profile: "stripe-api" },
} as const;
