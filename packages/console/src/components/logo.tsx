/** A shield whose top edge is a fort's battlements. app/icon.svg is the same with square corners, which stay sharp at 16 px. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" className={className}>
      <path d="M.5 1h3a.5.5 0 0 1 .5.5v2a.5.5 0 0 0 .5.5h1a.5.5 0 0 0 .5-.5v-2a.5.5 0 0 1 .5-.5h3a.5.5 0 0 1 .5.5v2a.5.5 0 0 0 .5.5h1a.5.5 0 0 0 .5-.5v-2a.5.5 0 0 1 .5-.5h3a.5.5 0 0 1 .5.5V8c0 3.8-3 6.2-8 8-5-1.8-8-4.2-8-8V1.5A.5.5 0 0 1 .5 1Z" />
    </svg>
  );
}

export function Logo({ badge, dark = false }: { badge?: string; dark?: boolean } = {}) {
  return (
    <span className={`flex items-center gap-2 text-[19px] font-semibold tracking-tight ${dark ? "text-white" : "text-foreground"}`}>
      <Mark className={`size-5.5 ${dark ? "text-[#b86bff]" : "text-primary"}`} />
      <span className="flex items-center gap-1.5">
        <span>
          AuthReins
          <span className={`ml-1 font-mono text-[12.5px] font-medium ${dark ? "text-white/60" : "text-muted-foreground"}`}>ZTG</span>
        </span>
        {badge && (
          <span
            className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider uppercase ${
              dark ? "border border-[#b86bff]/40 bg-[#8826D9]/25 text-[#dfc2ff]" : "bg-primary text-white shadow-xs"
            }`}
          >
            {badge}
          </span>
        )}
      </span>
    </span>
  );
}
