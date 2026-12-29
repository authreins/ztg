import type { Secret } from "@/lib/types";

type Text = { label: string; placeholder: string; hint?: string };

/** What the console says about one place for keys. To add one, see internal/secrets/doc.go. */
type Vault = {
  label: string;
  hint: string;
  name: Text;
  /** Anything else than this is cleared and never sent, because people paste the key itself. */
  isName: RegExp;
  notName: string;
  settings: (Text & { key: string })[];
  /** How a list names the place of one secret. */
  place: (name: string) => string;
};

export const vaults: Record<Exclude<Secret["provider"], "mock_sandbox">, Vault> = {
  aws_secrets_manager: {
    label: "AWS Secrets Manager",
    hint: "ZTG reads it for each call and forgets it afterwards",
    name: {
      label: "ARN of the secret",
      hint: "Its value must be the key as plain text, not JSON. Never enter the key itself here.",
      placeholder: "arn:aws:secretsmanager:us-east-1:123456789012:secret:stripe-AbCdEf",
    },
    isName: /^arn:aws[a-z-]*:secretsmanager:/,
    notName: "That is not the ARN of a secret, so it was cleared and not sent. If it was the key itself, store it in AWS Secrets Manager and enter its ARN here.",
    settings: [{ key: "role_arn", label: "ARN of the role that may read it", placeholder: "arn:aws:iam::123456789012:role/ztg-stripe" }],
    place: (name) => `AWS Secrets Manager, ${name.split(":secret:")[1] ?? name}`,
  },
  local_env: {
    label: "A variable on this server",
    hint: "For trying ZTG out on your own computer",
    name: { label: "Name of the variable", hint: "Only its name, for example ZTG_SECRET_STRIPE. Never enter the key itself.", placeholder: "ZTG_SECRET_STRIPE" },
    isName: /^ZTG_SECRET_[A-Z0-9_]+$/,
    notName: "That is not the name of a variable that starts with ZTG_SECRET_, so it was cleared and not sent. If it was the key itself, put it in the server’s settings and enter the variable’s name here.",
    settings: [],
    place: (name) => `Server variable ${name}`,
  },
};

export type VaultName = keyof typeof vaults;

export const vaultNames = Object.keys(vaults) as VaultName[];

export const keyPlace = (secret: Secret) => (secret.provider === "mock_sandbox" ? "Sandbox key" : vaults[secret.provider].place(secret.name ?? ""));
