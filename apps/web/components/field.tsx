const box =
  "w-full rounded-xl border border-border bg-card px-3.5 text-[14.5px] max-sm:text-base transition-shadow placeholder:text-faint/80 hover:border-faint/50 focus-visible:border-ring focus-visible:outline-4 focus-visible:outline-offset-0 focus-visible:outline-ring/15 aria-invalid:border-destructive disabled:opacity-60";

type Labels = { name: string; label: string; hint?: React.ReactNode };

export function Field({ name, label, hint, className = "", ...props }: Labels & React.ComponentProps<"input">) {
  return (
    <Labelled name={name} label={label} hint={hint}>
      <input id={name} name={name} required aria-describedby={hint ? `${name}-hint` : undefined} className={`min-h-10.5 ${box} ${className}`} {...props} />
    </Labelled>
  );
}

export function Select({ name, label, hint, className = "", ...props }: Labels & React.ComponentProps<"select">) {
  return (
    <Labelled name={name} label={label} hint={hint}>
      <select id={name} name={name} aria-describedby={hint ? `${name}-hint` : undefined} className={`min-h-10.5 pr-10 ${box} ${className}`} {...props} />
    </Labelled>
  );
}

export function TextArea({ name, label, hint, className = "", ...props }: Labels & React.ComponentProps<"textarea">) {
  return (
    <Labelled name={name} label={label} hint={hint}>
      <textarea id={name} name={name} spellCheck={false} aria-describedby={hint ? `${name}-hint` : undefined} className={`py-2.5 font-mono text-[13px] leading-relaxed ${box} ${className}`} {...props} />
    </Labelled>
  );
}

function Labelled({ name, label, hint, children }: Labels & { children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <label htmlFor={name} className="text-sm font-medium">
        {label}
      </label>
      {children}
      {hint && (
        <p id={`${name}-hint`} className="text-[13px] text-muted-foreground">
          {hint}
        </p>
      )}
    </div>
  );
}

/** One part of a long form: what it is about at the left, its fields at the right. */
export function Part({ title, text, children }: { title: string; text: string; children: React.ReactNode }) {
  return (
    <section className="grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-5 border-t border-border pt-8 first:border-0 first:pt-0 md:grid-cols-[230px_minmax(0,1fr)]">
      <div>
        <h2 className="font-semibold tracking-[-0.01em]">{title}</h2>
        <p className="mt-1 text-sm text-muted-foreground">{text}</p>
      </div>
      <div className="flex min-w-0 flex-col gap-6">{children}</div>
    </section>
  );
}

/** One radio button or checkbox with an explanation. */
export function Pick({ label, hint, type = "radio", ...props }: { label: string; hint?: string } & React.ComponentProps<"input">) {
  return (
    <label className="grid cursor-pointer grid-cols-[20px_minmax(0,1fr)] gap-3 rounded-2xl border border-border px-4 py-3.5 leading-snug font-medium transition-colors not-has-disabled:hover:border-faint/50 has-checked:border-primary has-checked:bg-ring-soft/60 has-disabled:cursor-default has-disabled:opacity-60">
      <input type={type} className="mt-0.5 size-4.5 accent-primary" {...props} />
      <span>
        {label}
        {hint && <span className="block text-sm font-normal text-muted-foreground">{hint}</span>}
      </span>
    </label>
  );
}

export function Choices({ legend, children }: { legend: string; children: React.ReactNode }) {
  return (
    <fieldset className="flex min-w-0 flex-col gap-2">
      <legend className="mb-2 text-sm font-medium">{legend}</legend>
      {children}
    </fieldset>
  );
}
