"use client";

import { Button } from "../components/button";
import { Mark } from "../components/logo";

export default function ErrorPage({ retry }: { error: unknown; retry: () => void }) {
  return (
    <main className="glow grid min-h-dvh place-items-center p-4">
      <div className="flex max-w-[480px] flex-col items-center rounded-[28px] bg-card px-6 py-10 text-center shadow-card ring-1 ring-border sm:px-10">
        <span className="grid size-15 place-items-center rounded-[20px] bg-ring-soft text-primary">
          <Mark className="size-7" />
        </span>
        <h1 className="mt-6 text-[28px] leading-tight font-semibold tracking-[-0.03em]">This page could not be loaded</h1>
        <p className="mt-2.5 mb-7 text-muted-foreground">Check that ztg-control is running and that the console can reach it, then try again.</p>
        <Button look="primary" onClick={() => retry()}>
          Try again
        </Button>
      </div>
    </main>
  );
}
