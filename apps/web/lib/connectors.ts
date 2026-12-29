import type { Secret } from "@/lib/types";

export function keyPlace(secret: Secret): string {
  switch (secret.provider) {
    case "aws_secrets_manager":
      return `AWS Secrets Manager, ${secret.name?.split(":secret:")[1] ?? secret.name}`;
    case "local_env":
      return `Server variable ${secret.name}`;
    case "mock_sandbox":
      return "Sandbox key";
  }
}

/** Why text can't be the name of a secret, or null. Pasted keys stop here and are never sent. */
export function wrongPlace(provider: Secret["provider"], name: string): string | null {
  if (provider === "aws_secrets_manager" && !/^arn:aws[a-z-]*:secretsmanager:/.test(name)) {
    return "That is not the ARN of a secret, so it was cleared and not sent. If it was the key itself, store it in AWS Secrets Manager and enter its ARN here.";
  }
  if (provider === "local_env" && !/^ZTG_SECRET_[A-Z0-9_]+$/.test(name)) {
    return "That is not the name of a variable that starts with ZTG_SECRET_, so it was cleared and not sent. If it was the key itself, put it in the server’s settings and enter the variable’s name here.";
  }
  return null;
}

export const presets = {
  stripe: { kind: "mcp", base_url: "https://mcp.stripe.com", profile: "stripe" },
  "stripe-api": { kind: "openapi", base_url: "https://api.stripe.com", profile: "stripe-api" },
} as const;
