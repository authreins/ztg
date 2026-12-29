/** One rein: it rises, makes the gate, turns in and crosses over the post. It reads as A and R. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" fill="none" aria-hidden="true" className={className}>
      <path d="M9 41.7V21a15 15 0 0 1 30 0v.5a7.5 7.5 0 0 1-7.5 7.5H19.5" stroke="currentColor" strokeWidth="6.6" strokeLinecap="round" />
      <path d="M35.7 33.27A12.5 12.5 0 0 0 42.3 27.79V41.7a3.3 3.3 0 0 1-6.6 0Z" fill="currentColor" />
    </svg>
  );
}

export function Logo() {
  return (
    <span className="flex items-center gap-2 text-xl font-semibold tracking-tight">
      <Mark className="size-7 text-primary" />
      AuthReins
    </span>
  );
}
