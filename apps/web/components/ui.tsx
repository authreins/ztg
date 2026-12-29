import Link from "next/link";
import { Icon, type IconName } from "@/components/icon";
import type { Tone } from "@/lib/calls";

export function PageHead({ title, children, action, back, icon, status }: { title: string; children?: React.ReactNode; action?: React.ReactNode; back?: { href: string; label: string }; icon?: React.ReactNode; status?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
      <div className="min-w-0">
        {back && (
          <nav aria-label="Where you are" className="mb-5 flex items-center gap-2 text-sm text-muted-foreground">
            <Link href={back.href} className="rounded-md hover:text-foreground">
              {back.label}
            </Link>
            <Icon name="chevron" className="size-3.5 text-faint" />
            <span aria-current="page" className="min-w-0 truncate font-medium text-foreground">
              {title}
            </span>
          </nav>
        )}
        <div className="flex items-center gap-4">
          {icon}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <h1 className="text-[clamp(24px,2.4vw,28px)] leading-[1.15] font-semibold tracking-[-0.03em] break-words">{title}</h1>
              {status}
            </div>
            {children && <p className="mt-1 max-w-[640px] text-[14.5px] leading-relaxed break-words text-muted-foreground">{children}</p>}
          </div>
        </div>
      </div>
      {action && <div className="flex flex-wrap items-center gap-2.5">{action}</div>}
    </div>
  );
}

/** A dark title bar over light contents, for what a machine says. */
export function Window({ title, children, className = "" }: { title: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <div className={`min-w-0 overflow-clip rounded-2xl border border-border bg-card ${className}`}>
      <div className="-m-px flex items-center gap-3 bg-deep px-4 py-2.5 font-mono text-[12.5px] text-deep-foreground">
        <span aria-hidden="true" className="flex gap-1.5">
          <span className="size-2 rounded-full bg-white/70" />
          <span className="size-2 rounded-full bg-white/45" />
          <span className="size-2 rounded-full bg-white/25" />
        </span>
        <span className="min-w-0 truncate">{title}</span>
      </div>
      {children}
    </div>
  );
}

export function Card({ title, hint, children, action, className = "" }: { title?: string; hint?: React.ReactNode; children?: React.ReactNode; action?: React.ReactNode; className?: string }) {
  return (
    <section className={`flex min-w-0 flex-col gap-5 overflow-clip rounded-[20px] border border-border bg-card p-5 shadow-xs sm:p-6 ${className}`}>
      {title && (
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-[16.5px] leading-snug font-semibold tracking-[-0.018em]">{title}</h2>
            {hint && <p className="mt-0.5 max-w-[620px] text-[14px] leading-relaxed text-muted-foreground">{hint}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

/** Rows that reach the edges of a Card, at its end. */
export function Rows({ children }: { children: React.ReactNode }) {
  return <ul className="-mx-5 -mb-5 border-t border-border first:-mt-5 first:border-0 sm:-mx-6 sm:-mb-6 sm:first:-mt-6 [&>li]:border-border [&>li]:px-5 [&>li]:py-3.5 sm:[&>li]:px-6 [&>li+li]:border-t">{children}</ul>;
}

/** What a page shows when it has nothing yet. */
export function Empty({ icon, title, children, action }: { icon: IconName; title: string; children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <section className="glow-middle flex flex-col items-center rounded-[20px] border border-border px-6 py-20 text-center shadow-xs">
      <span className="grid size-14 place-items-center rounded-2xl bg-card text-primary shadow-card ring-1 ring-border">
        <Icon name={icon} className="size-6.5" />
      </span>
      <h2 className="mt-5 text-xl font-semibold tracking-[-0.02em]">{title}</h2>
      <p className="mt-1.5 max-w-[440px] text-muted-foreground">{children}</p>
      {action && <div className="mt-6">{action}</div>}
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
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[12.5px] leading-none font-medium whitespace-nowrap ${pills[tone]}`}>
      <span className="size-1.5 rounded-full bg-current" />
      {children}
    </span>
  );
}

const marks: Record<Tone, IconName> = { ok: "check", wait: "clock", no: "cross", plain: "arrow" };

/** The outcome of a call as a picture. The word must stand next to it. */
export function Outcome({ tone, className = "size-9 rounded-xl" }: { tone: Tone; className?: string }) {
  return (
    <span className={`grid shrink-0 place-items-center ${pills[tone]} ${className}`}>
      <Icon name={marks[tone]} className="size-1/2" />
    </span>
  );
}

/** The first letter of a connector. */
export function Letter({ name, className = "size-11 rounded-[14px] text-lg" }: { name: string; className?: string }) {
  return (
    <span aria-hidden="true" className={`grid shrink-0 place-items-center bg-canvas font-semibold uppercase ring-1 ring-border ${className}`}>
      {name.slice(0, 1)}
    </span>
  );
}

export function Badge({ icon, className = "size-11 rounded-[14px]" }: { icon: IconName; className?: string }) {
  return (
    <span className={`grid shrink-0 place-items-center bg-ring-soft text-primary ${className}`}>
      <Icon name={icon} className="size-1/2" />
    </span>
  );
}

const notes: Record<Tone, { colour: string; icon: IconName }> = {
  ok: { colour: "bg-ok-soft [&>div>svg]:text-ok", icon: "check" },
  wait: { colour: "bg-wait-soft [&>div>svg]:text-wait", icon: "alert" },
  no: { colour: "bg-destructive-soft [&>div>svg]:text-destructive", icon: "alert" },
  plain: { colour: "bg-canvas [&>div>svg]:text-muted-foreground", icon: "arrow" },
};

export function Note({ tone = "plain", children, className = "", action }: { tone?: Tone; children: React.ReactNode; className?: string; action?: React.ReactNode }) {
  const { colour, icon } = notes[tone];
  return (
    <div className={`flex flex-wrap items-center gap-x-4 gap-y-2.5 rounded-2xl px-4 py-3 text-[14.5px] ${colour} ${className}`}>
      <div className="flex min-w-0 flex-1 basis-60 items-start gap-3">
        <Icon name={icon} className="mt-px size-5" />
        <div className="min-w-0 flex-1 break-words">{children}</div>
      </div>
      {action}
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
  return <pre className={`rounded-2xl border border-border bg-canvas px-4.5 py-4 font-mono text-[13px] leading-relaxed break-words whitespace-pre-wrap ${className}`}>{children}</pre>;
}

export function Facts({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[96px_minmax(0,1fr)] gap-x-4 gap-y-2.5 text-sm">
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
export function Tabs({ label, items }: { label: string; items: { href: string; label: string; current: boolean; count?: number }[] }) {
  return (
    <nav aria-label={label} className="flex gap-6 overflow-x-auto border-b border-border">
      {items.map((item) => (
        <Link
          key={item.href}
          href={item.href}
          aria-current={item.current ? "page" : undefined}
          className="-mb-px flex min-h-10.5 shrink-0 items-center gap-2 border-b-2 border-transparent text-[14.5px] font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:-outline-offset-2 aria-[current]:border-primary aria-[current]:text-foreground"
        >
          {item.label}
          {item.count !== undefined && item.count > 0 && <span className="rounded-full bg-wait-soft px-2 py-0.5 text-xs font-semibold text-wait">{item.count}</span>}
        </Link>
      ))}
    </nav>
  );
}

/** The way of a call: who asks, through the gate, to what. */
export function Way({ from, to }: { from: string; to: string }) {
  return (
    <p className="flex min-w-0 flex-wrap items-center gap-2 text-sm font-medium">
      <Chip icon="agents" text={from} />
      <span aria-hidden="true" className="w-6 border-t border-dashed border-faint/60" />
      <span className="sr-only">to</span>
      <Chip icon="connectors" text={to} />
    </p>
  );
}

function Chip({ icon, text }: { icon: IconName; text: string }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-2 rounded-xl border border-border bg-card py-1 pr-3 pl-1 shadow-xs">
      <span className="grid size-6.5 shrink-0 place-items-center rounded-lg bg-canvas">
        <Icon name={icon} className="size-4" />
      </span>
      <span className="break-all">{text}</span>
    </span>
  );
}

function flatten(value: unknown, path = ""): [string, string][] {
  if (typeof value === "object" && value !== null && Object.keys(value).length > 0) {
    return Object.entries(value).flatMap(([key, inner]) => flatten(inner, path ? `${path}.${key}` : key));
  }
  return [[path, JSON.stringify(value)]];
}

/** The exact arguments of a call, one under the other, and as the JSON that was sent. */
export function Arguments({ value, title }: { value: unknown; title: string }) {
  const rows = value === undefined || value === null || (typeof value === "object" && Object.keys(value).length === 0) ? [] : flatten(value);
  if (rows.length === 0) return <p className="text-sm text-muted-foreground">The call has no arguments.</p>;
  return (
    <Window title={title}>
      <dl className="font-mono text-[13px]">
        {rows.map(([name, text]) => (
          <div key={name} className="flex flex-wrap justify-between gap-x-5 gap-y-0.5 border-b border-border px-4 py-2.5">
            <dt className="break-all text-muted-foreground">{name || "value"}</dt>
            <dd className="break-all">{text}</dd>
          </div>
        ))}
      </dl>
      <details className="px-4 py-2.5 text-[13px]">
        <summary className="cursor-pointer text-muted-foreground hover:text-foreground">As JSON</summary>
        <pre className="mt-2 font-mono leading-relaxed break-words whitespace-pre-wrap">{JSON.stringify(value, null, 2)}</pre>
      </details>
    </Window>
  );
}
