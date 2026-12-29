"use client";

import { useSyncExternalStore } from "react";

const everySecond = (changed: () => void) => {
  const timer = setInterval(changed, 1000);
  return () => clearInterval(timer);
};
const never = () => () => {};

/** Seconds left until a moment, or null while the server renders the page. */
export function useSecondsLeft(until: string): number | null {
  const now = useSyncExternalStore(everySecond, () => Math.floor(Date.now() / 1000), () => 0);
  return now === 0 ? null : Math.max(0, Math.floor(Date.parse(until) / 1000) - now);
}

/** A moment in the reader's own time zone, which the server does not know. */
export function Time({ at, date = true }: { at: string; date?: boolean }) {
  const inBrowser = useSyncExternalStore(never, () => true, () => false);
  const zone = inBrowser ? undefined : "UTC";
  const moment = new Date(at);
  const time = moment.toLocaleTimeString("en-US", { hourCycle: "h23", hour: "2-digit", minute: "2-digit", second: date ? undefined : "2-digit", timeZone: zone });
  return (
    <time dateTime={at} className="whitespace-nowrap tabular-nums">
      {date && moment.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: zone }) + ", "}
      {time}
      {!inBrowser && " UTC"}
    </time>
  );
}

export function Countdown({ seconds }: { seconds: number }) {
  const two = (n: number) => String(n).padStart(2, "0");
  const hours = Math.floor(seconds / 3600);
  return (
    // Hidden from screen readers, which would otherwise read it out every second.
    <span aria-hidden="true" className="font-mono tabular-nums">
      {hours > 0 && `${hours}:`}
      {two(Math.floor(seconds / 60) % 60)}:{two(seconds % 60)}
    </span>
  );
}
