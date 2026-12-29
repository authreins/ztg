/** A fort with a shield in front of its wall. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" fill="currentColor" aria-hidden="true" className={className}>
      <path d="M13.12 40L3.6 40Q2.5 40 2.5 38.9L2.5 5.1Q2.5 4 3.6 4L6.9 4Q8 4 8 5.1L8 7.7Q8 8.8 9.1 8.8L10.9 8.8Q12 8.8 12 7.7L12 5.1Q12 4 13.1 4L16.4 4Q17.5 4 17.5 5.1L17.5 9.4Q17.5 10.5 18.6 10.5L29.4 10.5Q30.5 10.5 30.5 9.4L30.5 5.1Q30.5 4 31.6 4L34.9 4Q36 4 36 5.1L36 7.7Q36 8.8 37.1 8.8L38.9 8.8Q40 8.8 40 7.7L40 5.1Q40 4 41.1 4L44.4 4Q45.5 4 45.5 5.1L45.5 38.9Q45.5 40 44.4 40L34.88 40C37.39 37.39 39 34.15 39 30.1V18.22C33.9 18.22 29.1 17.06 24 13.6C18.9 17.06 14.1 18.22 9 18.22V30.1C9 34.15 10.61 37.39 13.12 40Z" />
      <path d="M24 17.2C20.09 19.91 16.41 20.81 12.5 20.81V30.1C12.5 36.81 18.02 40.68 24 43C29.98 40.68 35.5 36.81 35.5 30.1V20.81C31.59 20.81 27.91 19.91 24 17.2Z" />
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
