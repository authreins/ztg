"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/button";
import { Dialog } from "@/components/dialog";
import { Note, Problem } from "@/components/ui";
import { send, type ApiError } from "@/lib/api";
import type { Pack } from "@/lib/types";

/** Changes a pack, or makes a new one. latest is the starter pack that it came from, if ZTG has another version now. */
export function Editor({ pack, start, latest, admin }: { pack?: Pack; start: string; latest?: string; admin: boolean }) {
  const router = useRouter();
  const [text, setText] = useState(start);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [saved, setSaved] = useState(false);
  const lines = text.split("\n").length;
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
    <>
      {latest && admin && text !== latest && (
        <Note tone="wait" action={<Button onClick={() => setText(latest)}>Load the newer version</Button>}>
          ZTG has a newer version of this starter pack. Loading it replaces the text below, with your changes. Nothing is saved until you press Save.
        </Note>
      )}
      <div className="flex flex-col overflow-clip rounded-[20px] bg-deep text-deep-foreground">
        <label htmlFor="yaml" className="border-b border-white/8 px-5 py-3 text-[13px] text-white/70">
          Rules, as YAML
        </label>
        <div className="flex py-4 font-mono text-[13px] leading-[22px]">
          <pre aria-hidden="true" className="w-13 shrink-0 pr-3 text-right text-white/40 select-none">
            {Array.from({ length: lines }, (_, i) => i + 1).join("\n")}
          </pre>
          <textarea
            id="yaml"
            name="yaml"
            wrap="off"
            spellCheck={false}
            rows={Math.max(20, lines)}
            readOnly={!admin}
            value={text}
            aria-invalid={error?.code === "INVALID_POLICY"}
            onChange={(event) => {
              setText(event.target.value);
              setSaved(false);
            }}
            className="min-w-0 flex-1 resize-none overflow-x-auto overflow-y-hidden pr-5 pl-2 caret-white outline-offset-4 focus-visible:outline-white/50"
          />
        </div>
      </div>
      <Problem error={error} />
      <div role="status" className="empty:hidden">
        {saved && !changed && <Note tone="ok">Saved. It takes effect when you publish the policy.</Note>}
      </div>
      {admin && (
        <div className={`flex flex-wrap items-center gap-2.5 ${changed ? "sticky bottom-19 rounded-2xl bg-card p-2.5 shadow-card ring-1 ring-foreground/6 lg:bottom-4" : ""}`}>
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
    </>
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
