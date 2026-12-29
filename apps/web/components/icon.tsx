// Drawn on a 24 by 24 grid with one line weight.
const paths = {
  live: "M3 12h4l3-8 4 16 3-8h4",
  approvals: "M21 12a9 9 0 1 1-4.5-7.8M21 5.5 12 14.5l-3-3",
  agents: "M7 9h10a3 3 0 0 1 3 3v5a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3v-5a3 3 0 0 1 3-3ZM12 9V5m-1.5-1.5h3M9.2 14v1M14.8 14v1M1.5 13.5v2M22.5 13.5v2",
  policies: "M4 7h8M18 7h2M4 17h2M12 17h8M15 4.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5ZM9 14.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5Z",
  connectors: "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0V8ZM12 17v4",
  audit: "M6 3h8l5 5v13H6V3ZM14 3v5h5M9.5 13h6M9.5 17h6",
  key: "M8 11a4.5 4.5 0 1 1 0 9 4.5 4.5 0 0 1 0-9ZM11.3 12.2 20 3.5M16.5 7l3 3",
  stop: "M12 3v8M6.3 6.8a8 8 0 1 0 11.4 0",
  out: "M10 4H5v16h5M15 8l4 4-4 4M19 12H10",
  plus: "M12 5v14M5 12h14",
  arrow: "M5 12h14M13 6l6 6-6 6",
  terminal: "M5 7l4.5 5L5 17M12.5 17H19",
  nodes: "M5 9.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5ZM19 3.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5ZM19 15.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5ZM7.3 10.8l9.4-3.7M7.3 13.2l9.4 3.7",
  server: "M4 4h16v7H4V4ZM4 13h16v7H4v-7ZM7.5 7.5v.1M7.5 16.5v.1",
  card: "M3 6h18v12H3V6ZM3 10h18M6.5 14.5h4",
  code: "M8.5 7l-5 5 5 5M15.5 7l5 5-5 5",
  check: "M5 12.5 10 17.5 19.5 7",
  cross: "M6 6l12 12M18 6 6 18",
  clock: "M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18ZM12 7.5V12l3 2",
  copy: "M9 9h11v11H9V9ZM5 15H4V4h11v1",
  person: "M12 4a4 4 0 1 1 0 8 4 4 0 0 1 0-8ZM4.5 20.5c.8-3.6 3.7-5.5 7.5-5.5s6.7 1.9 7.5 5.5",
  shield: "M12 3l7.5 2.8v5.7c0 4.7-3 7.9-7.5 9.5-4.5-1.6-7.5-4.8-7.5-9.5V5.8L12 3ZM8.8 12l2.3 2.3 4.3-4.6",
  limit: "M4 18a8.5 8.5 0 1 1 16 0M12 15l4-5",
  eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12ZM12 9.3a2.7 2.7 0 1 1 0 5.4 2.7 2.7 0 0 1 0-5.4Z",
  hidden: "M4 4l16 16M9.5 5.9A9 9 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a16 16 0 0 1-3 3.7M6 7.7A16 16 0 0 0 2.5 12S6 18.5 12 18.5a9 9 0 0 0 3.5-.7",
  alert: "M12 4 21.5 20h-19L12 4ZM12 10v4.5M12 17.2v.1",
  pause: "M8 5v14M16 5v14",
  play: "M7 4.5v15l12-7.5-12-7.5Z",
  chevron: "M9 6l6 6-6 6",
  send: "M21 3 10 14M21 3l-6.5 18L10 14 3 9.5 21 3Z",
} as const;

export type IconName = keyof typeof paths;

/** A decoration next to a word. An icon that stands alone needs a label on its button or link. */
export function Icon({ name, className = "size-5" }: { name: IconName; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={`shrink-0 ${className}`}>
      <path d={paths[name]} />
    </svg>
  );
}
