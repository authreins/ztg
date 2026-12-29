"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/button";
import { Dialog } from "@/components/dialog";
import { TextArea } from "@/components/field";
import { Card, Note, Problem } from "@/components/ui";
import { send, type ApiError } from "@/lib/api";
import type { Pack } from "@/lib/types";

/** Changes a pack, or makes a new one. latest is the starter pack that it came from, if ZTG has another version now. */
export function Editor({ pack, start, latest, admin }: { pack?: Pack; start: string; latest?: string; admin: boolean }) {
  const router = useRouter();
  const [text, setText] = useState(start);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [saved, setSaved] = useState(false);
  const changed = text !== (pack?.source_yaml ?? "");

  async function save() {
    setBusy(true);
    setError(null);
    setSaved(false);
    const result = pack ? await send<Pack>("PUT", `packs/${pack.name}`, { source_yaml: text }) : await send<Pack>("POST", "packs", { source_yaml: text });
    setBusy(false);
    if (!result.ok) return setError(result.error);
    if (pack) setSaved(true);
    else router.push(`/policies/${result.data.name}`);
    router.refresh();
  }

  return (
    <Card>
      {latest && admin && text !== latest && (
        <Note tone="wait" className="flex flex-wrap items-center justify-between gap-3">
          <span className="max-w-[720px]">ZTG has a newer version of this starter pack. Loading it replaces the text below, with your changes. Nothing is saved until you press Save.</span>
          <Button onClick={() => setText(latest)}>Load the newer version</Button>
        </Note>
      )}
      <TextArea
        name="yaml"
        label="Rules, as YAML"
        rows={28}
        readOnly={!admin}
        value={text}
        aria-invalid={error?.code === "INVALID_POLICY"}
        onChange={(event) => {
          setText(event.target.value);
          setSaved(false);
        }}
      />
      <Problem error={error} />
      <div role="status" className="empty:hidden">
        {saved && !changed && <Note tone="ok">Saved. It takes effect when you publish the policy.</Note>}
      </div>
      {admin && (
        <div className="flex flex-wrap items-center gap-2.5">
          <Button look="primary" disabled={busy || !changed} onClick={save}>
            {busy ? "Checking…" : pack ? "Save" : "Make the pack"}
          </Button>
          {pack && (
            <Button disabled={busy || !changed} onClick={() => setText(pack.source_yaml)}>
              Undo my changes
            </Button>
          )}
          {pack && pack.agents.length === 0 && <DeletePack name={pack.name} />}
        </div>
      )}
    </Card>
  );
}

function DeletePack({ name }: { name: string }) {
  const router = useRouter();
  const [error, setError] = useState<ApiError | null>(null);
  return (
    <Dialog open="Delete the pack" title={`Delete ${name}?`} look="danger">
      {(close) => (
        <>
          <p className="text-muted-foreground">No agent uses it. Its rules can’t be brought back.</p>
          <Problem error={error} />
          <div className="flex justify-end gap-2.5">
            <Button onClick={close}>Cancel</Button>
            <Button
              look="danger"
              onClick={async () => {
                const result = await send("DELETE", `packs/${name}`);
                if (!result.ok) return setError(result.error);
                router.push("/policies");
                router.refresh();
              }}
            >
              Delete
            </Button>
          </div>
        </>
      )}
    </Dialog>
  );
}
