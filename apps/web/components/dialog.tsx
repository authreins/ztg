"use client";

import { useId } from "react";
import { Button } from "@/components/button";
import { Icon, type IconName } from "@/components/icon";

/** A button that opens a dialog. children gets a function that closes it. */
export function Dialog({ open, title, look, disabled, icon, className, children }: { icon?: IconName; className?: string; open: string; title: string; look?: "primary" | "plain" | "danger"; disabled?: boolean; children: (close: () => void) => React.ReactNode }) {
  const id = useId();
  const dialog = () => document.getElementById(id) as HTMLDialogElement | null;
  return (
    <>
      <Button look={look} disabled={disabled} className={className} onClick={() => dialog()?.showModal()}>
        {icon && <Icon name={icon} className="size-4.5" />}
        {open}
      </Button>
      <dialog id={id} aria-label={title} className="m-auto w-[min(480px,calc(100vw-32px))] rounded-[24px] bg-card text-foreground shadow-card backdrop:bg-foreground/35 backdrop:backdrop-blur-xs">
        <div className="flex flex-col gap-4.5 p-6 text-left font-normal whitespace-normal sm:p-7">
          <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em]">{title}</h2>
          {children(() => dialog()?.close())}
        </div>
      </dialog>
    </>
  );
}
