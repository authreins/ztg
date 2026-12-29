"use client";

import { useId } from "react";
import { Button } from "@/components/button";

/** A button that opens a dialog. children gets a function that closes it. */
export function Dialog({ open, title, look, disabled, children }: { open: string; title: string; look?: "primary" | "plain" | "danger"; disabled?: boolean; children: (close: () => void) => React.ReactNode }) {
  const id = useId();
  const dialog = () => document.getElementById(id) as HTMLDialogElement | null;
  return (
    <>
      <Button look={look} disabled={disabled} onClick={() => dialog()?.showModal()}>
        {open}
      </Button>
      <dialog id={id} aria-label={title} className="m-auto w-[min(480px,calc(100vw-32px))] rounded-[22px] border border-border bg-card text-foreground shadow-card backdrop:bg-foreground/30">
        <div className="flex flex-col gap-4.5 p-5 text-left whitespace-normal sm:p-6">
          <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em]">{title}</h2>
          {children(() => dialog()?.close())}
        </div>
      </dialog>
    </>
  );
}
