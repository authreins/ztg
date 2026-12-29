const box = "w-full rounded-[11px] border border-border bg-background px-3 text-base aria-invalid:border-destructive disabled:opacity-60";

type Labels = { name: string; label: string; hint?: React.ReactNode };

export function Field({ name, label, hint, className = "", ...props }: Labels & React.ComponentProps<"input">) {
  return (
    <Labelled name={name} label={label} hint={hint}>
      <input id={name} name={name} required aria-describedby={hint ? `${name}-hint` : undefined} className={`min-h-11.5 ${box} ${className}`} {...props} />
    </Labelled>
  );
}

export function Select({ name, label, hint, className = "", ...props }: Labels & React.ComponentProps<"select">) {
  return (
    <Labelled name={name} label={label} hint={hint}>
      <select id={name} name={name} aria-describedby={hint ? `${name}-hint` : undefined} className={`min-h-11.5 pr-10 ${box} ${className}`} {...props} />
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

/** One radio button or checkbox with an explanation. */
export function Pick({ label, hint, type = "radio", ...props }: { label: string; hint?: string } & React.ComponentProps<"input">) {
  return (
    <label className="grid cursor-pointer grid-cols-[20px_minmax(0,1fr)] gap-3 rounded-[13px] border border-border px-3.5 py-3 leading-snug has-checked:border-foreground has-disabled:cursor-default has-disabled:opacity-60">
      <input type={type} className="mt-0.5 size-4.5 accent-foreground" {...props} />
      <span>
        {label}
        {hint && <span className="block text-[13px] text-muted-foreground">{hint}</span>}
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
