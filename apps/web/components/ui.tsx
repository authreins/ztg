import Link from "next/link";
import type { Tone } from "@/lib/calls";

export function PageHead({ title, children, action, back }: { title: string; children?: React.ReactNode; action?: React.ReactNode; back?: { href: string; label: string } }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-x-5 gap-y-4">
      <div className="min-w-0">
        {back && (
          <Link href={back.href} className="mb-3 inline-block text-sm text-muted-foreground underline decoration-border underline-offset-3 hover:text-foreground">
            {back.label}
          </Link>
        )}
        <h1 className="text-[clamp(34px,4vw,48px)] leading-[1.08] font-semibold tracking-[-0.03em] break-words">{title}</h1>
        {children && <p className="mt-2.5 max-w-[640px] text-[17px] text-muted-foreground">{children}</p>}
      </div>
      {action && <div className="flex flex-wrap gap-2.5">{action}</div>}
    </div>
  );
}

/** Cards that share hairlines. Each draws its own, so that a gap at the end stays empty. */
export function Grid({ children, className = "sm:grid-cols-2" }: { children: React.ReactNode; className?: string }) {
  return <div className={`grid gap-px overflow-clip rounded-[22px] border border-border bg-card ${className}`}>{children}</div>;
}

export function Cell({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <article className={`flex min-w-0 flex-col gap-4.5 p-4.5 outline outline-border sm:p-6 ${className}`}>{children}</article>;
}

export function Card({ title, children, action, className = "" }: { title?: string; children: React.ReactNode; action?: React.ReactNode; className?: string }) {
  return (
    <section className={`flex min-w-0 flex-col gap-4 rounded-[22px] border border-border bg-card p-4.5 sm:p-6 ${className}`}>
      {title && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-[22px] leading-tight font-semibold tracking-[-0.02em]">{title}</h2>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

const pills: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok",
  wait: "bg-wait-soft text-wait",
  no: "bg-destructive-soft text-destructive",
  plain: "bg-muted text-muted-foreground",
};

export function Pill({ tone = "plain", children }: { tone?: Tone; children: React.ReactNode }) {
  return <span className={`inline-block rounded-full px-2.5 py-0.5 text-[13px] font-medium whitespace-nowrap ${pills[tone]}`}>{children}</span>;
}

const notes: Record<Tone, string> = { ok: "bg-ok-soft", wait: "bg-wait-soft", no: "bg-destructive-soft", plain: "bg-muted" };

export function Note({ tone = "plain", children, className = "", ...props }: React.ComponentProps<"div"> & { tone?: Tone }) {
  return (
    <div className={`rounded-[14px] px-4 py-3 text-[14.5px] break-words ${notes[tone]} ${className}`} {...props}>
      {children}
    </div>
  );
}

/** Says why something failed. The alert role is there before the text, so that screen readers read it. */
export function Problem({ error, before }: { error: { message: string } | null; before?: string }) {
  return (
    <div role="alert" className="empty:hidden">
      {error && (
        <Note tone="no">
          {before} {error.message}
        </Note>
      )}
    </div>
  );
}

export function Code({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <pre className={`rounded-[14px] bg-deep px-4 py-3.5 font-mono text-[13px] leading-relaxed break-words whitespace-pre-wrap text-deep-foreground ${className}`}>{children}</pre>;
}

export function Facts({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[104px_minmax(0,1fr)] gap-x-3 gap-y-2 text-sm">
      {rows.map(([name, value]) => (
        <div key={name} className="contents">
          <dt className="text-muted-foreground">{name}</dt>
          <dd className="break-words">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Links that work like tabs. */
export function Tabs({ label, items }: { label: string; items: { href: string; label: string; current: boolean }[] }) {
  return (
    <nav aria-label={label} className="inline-flex max-w-full gap-0.5 self-start overflow-x-auto rounded-full bg-muted p-0.75">
      {items.map((item) => (
        <Link
          key={item.href}
          href={item.href}
          aria-current={item.current ? "page" : undefined}
          className="flex min-h-9.5 shrink-0 items-center rounded-full px-4 text-sm font-medium text-muted-foreground aria-[current]:bg-card aria-[current]:text-foreground aria-[current]:shadow-sm"
        >
          {item.label}
        </Link>
      ))}
    </nav>
  );
}
