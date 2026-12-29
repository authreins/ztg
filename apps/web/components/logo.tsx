/** A fort with a shield at its right. Below about 24 px it is too fine: use the shape of app/icon.svg. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" fill="currentColor" aria-hidden="true" className={className}>
      <path d="M19.85 40.5L3.1 40.5Q2 40.5 2 39.4L2 5.6Q2 4.5 3.1 4.5L5.9 4.5Q7 4.5 7 5.6L7 8Q7 9.1 8.1 9.1L9.5 9.1Q10.6 9.1 10.6 8L10.6 5.6Q10.6 4.5 11.7 4.5L14.5 4.5Q15.6 4.5 15.6 5.6L15.6 9.8Q15.6 10.9 16.7 10.9L19.3 10.9Q20.4 10.9 20.4 9.8L20.4 5.6Q20.4 4.5 21.5 4.5L24.3 4.5Q25.4 4.5 25.4 5.6L25.4 8Q25.4 9.1 26.5 9.1L27.9 9.1Q29 9.1 29 8L29 5.6Q29 4.5 30.1 4.5L32.9 4.5Q34 4.5 34 5.6L34 14.52C29.2 17.83 24.66 18.95 19.85 18.95V31.25C19.85 34.94 21.06 37.98 23.03 40.5Z" />
      <path d="M34.5 17.5C30.5 20.39 26.74 21.35 22.75 21.35V31.25C22.75 38.4 28.39 42.53 34.5 45C40.61 42.53 46.25 38.4 46.25 31.25V21.35C42.26 21.35 38.49 20.39 34.5 17.5Z" />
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
