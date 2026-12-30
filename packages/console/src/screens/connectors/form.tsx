"use client";

import { useRouter } from "next/navigation";
import { useState, type SubmitEvent } from "react";
import { Button, LinkButton } from "../../components/button";
import { Choices, Field, Part, Pick, Select } from "../../components/field";
import { Card, Code, Note, Problem } from "../../components/ui";
import { send, type ApiError } from "../../lib/api";
import { presets } from "../../lib/connectors";
import type { Connector } from "../../lib/types";
import { vaultNames, vaults, type VaultName } from "../../lib/vaults";

type Preset = keyof typeof presets | "other";

/** Adds a connector, or changes the one that it gets. */
export function ConnectorForm({ connector, taken, profiles, externalID }: { connector?: Connector; taken: string[]; profiles: string[]; externalID: string }) {
  const router = useRouter();
  const [preset, setPreset] = useState<Preset>(connector ? "other" : !taken.includes("stripe") ? "stripe" : !taken.includes("stripe-api") ? "stripe-api" : "other");
  const isExistingSandbox = connector?.secret.provider === "mock_sandbox";
  const [keepSandbox, setKeepSandbox] = useState(isExistingSandbox);
  const [provider, setProvider] = useState<VaultName>(connector && connector.secret.provider !== "mock_sandbox" ? connector.secret.provider : "aws_secrets_manager");
  const vault = vaults[provider];
  const [secret, setSecret] = useState(connector?.secret.provider === "mock_sandbox" ? "" : (connector?.secret.name ?? ""));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [created, setCreated] = useState("");

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const text = (name: string) => String(form.get(name) ?? "").trim();
    if (!keepSandbox && !vault.isName.test(secret.trim())) {
      setSecret("");
      setError({ code: "PASTED_KEY", message: vault.notName });
      document.getElementById("secret")?.focus();
      return;
    }
    const known = preset === "other" ? null : presets[preset];
    const slug = connector?.slug ?? (preset === "other" ? text("slug") : preset);
    const secretPayload = keepSandbox
      ? { provider: "mock_sandbox" as const, name: connector?.secret.name ?? "", settings: connector?.secret.settings ?? {} }
      : { provider, name: secret.trim(), settings: Object.fromEntries(vault.settings.map((s) => [s.key, text(s.key)])) };
    const fields = {
      base_url: known?.base_url ?? text("base_url"),
      profile: known?.profile ?? text("profile"),
      secret: secretPayload,
    };
    setBusy(true);
    setError(null);
    const saved = connector ? await send("PUT", `connectors/${slug}`, fields) : await send("POST", "connectors", { slug, kind: known?.kind ?? "mcp", ...fields });
    if (!saved.ok) {
      setError(saved.error);
      setBusy(false);
      return;
    }
    const read = await send("POST", `connectors/${slug}/refresh`, {});
    setBusy(false);
    if (!read.ok) {
      setError(read.error);
      if (!connector) setCreated(slug);
      router.refresh();
      return;
    }
    router.push(`/connectors/${slug}`);
  }

  if (created) {
    return (
      <Card title="The connector is saved, but it does not work yet" className="max-w-[720px]">
        <Problem error={error} />
        <p className="text-muted-foreground">Open it to correct the address or the place of the key, then read the tools again.</p>
        <div>
          <LinkButton href={`/connectors/${created}?view=settings`} look="primary">
            Open {created}
          </LinkButton>
        </div>
      </Card>
    );
  }
  return (
    // post, so that a form sent before the script has loaded keeps a pasted key out of the address.
    <form method="post" onSubmit={submit} className="flex max-w-[860px] flex-col gap-9">
      {(!connector || preset === "other") && (
        <Part title="Service" text="What your agents will reach through the gateway.">
          {!connector && (
            <Choices legend="What do you want to connect?">
              <Pick name="preset" label="Stripe, for Claude Code" hint={`Stripe’s MCP server at mcp.stripe.com${taken.includes("stripe") ? ". Already added" : ""}`} checked={preset === "stripe"} disabled={taken.includes("stripe")} onChange={() => setPreset("stripe")} />
              <Pick name="preset" label="Stripe’s REST API, for scripts" hint={`api.stripe.com${taken.includes("stripe-api") ? ". Already added" : ""}`} checked={preset === "stripe-api"} disabled={taken.includes("stripe-api")} onChange={() => setPreset("stripe-api")} />
              <Pick name="preset" label="Another MCP server" hint="You also write its rules yourself" checked={preset === "other"} onChange={() => setPreset("other")} />
            </Choices>
          )}
          {preset === "other" && (
            <>
              {!connector && <Field name="slug" label="Short name" hint="Lowercase letters, digits and dashes. Rules use this name, and it can’t change later." pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" maxLength={63} autoComplete="off" autoCapitalize="none" />}
              <Field name="base_url" label="Address" type="url" defaultValue={connector?.base_url} placeholder="https://mcp.example.com" autoComplete="off" />
              <Select name="profile" label="Connector Profile" hint="Says which tools read, which write, and where the amount is. Without one, every tool counts as a write with an unknown amount." defaultValue={connector?.profile ?? ""}>
                <option value="">None</option>
                {profiles.map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </Select>
            </>
          )}
        </Part>
      )}
      <Part title="Key" text="ZTG stores only where the key is, never the key.">
        <Choices legend="Where is the key?">
          {isExistingSandbox && (
            <Pick
              name="provider"
              label="Sandbox key (current)"
              hint="Keep the built-in mock sandbox credential for this connector"
              checked={keepSandbox}
              onChange={() => setKeepSandbox(true)}
            />
          )}
          {vaultNames.map((v) => (
            <Pick
              key={v}
              name="provider"
              label={vaults[v].label}
              hint={vaults[v].hint}
              checked={!keepSandbox && provider === v}
              onChange={() => {
                setKeepSandbox(false);
                setProvider(v);
              }}
            />
          ))}
        </Choices>
        {!keepSandbox && (
          <>
            <Field
              name="secret"
              {...vault.name}
              aria-invalid={error?.code === "PASTED_KEY"}
              value={secret}
              onChange={(event) => setSecret(event.target.value)}
              autoComplete="off"
              spellCheck={false}
              className="font-mono"
            />
            {vault.settings.map(({ key, ...field }) => (
              <Field key={provider + key} name={key} {...field} defaultValue={provider === connector?.secret.provider ? connector.secret.settings?.[key] : undefined} autoComplete="off" spellCheck={false} className="font-mono" />
            ))}
            {provider === "aws_secrets_manager" && (
              <details className="rounded-2xl bg-canvas px-4.5 py-3.5">
                <summary className="cursor-pointer font-medium">How to set up the role in AWS</summary>
                <div className="mt-3 flex flex-col gap-3 text-muted-foreground">
                  <p>Create a role with this trust policy. The external ID belongs to your gateway, and makes AWS refuse everybody else.</p>
                  <Code>{trustPolicy(externalID)}</Code>
                  <p>Then give the role this permission, for this one secret:</p>
                  <Code>{permission(secret)}</Code>
                </div>
              </details>
            )}
          </>
        )}
      </Part>
      <Problem error={error} />
      {!connector && <Note>ZTG then asks the server for its tools. They stay hidden from agents until you approve them.</Note>}
      <div className="flex justify-end border-t border-border pt-6">
        <Button type="submit" look="primary" disabled={busy}>
          {busy ? "Reading the tools…" : connector ? "Save and read the tools" : "Add connector"}
        </Button>
      </div>
    </form>
  );
}

const trustPolicy = (externalID: string) =>
  JSON.stringify(
    {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { AWS: "ARN of the IAM role or user that ZTG runs as" }, Action: "sts:AssumeRole", Condition: { StringEquals: { "sts:ExternalId": externalID } } }],
    },
    null,
    2,
  );

const permission = (secret: string) =>
  JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: secret.startsWith("arn:aws") ? secret : "ARN of the secret" }] }, null, 2);
