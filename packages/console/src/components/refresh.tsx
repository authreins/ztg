"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** Loads the page's data again every two seconds. Show it only while something is on its way. */
export function Refresh() {
  const router = useRouter();
  useEffect(() => {
    const timer = setInterval(() => router.refresh(), 2000);
    return () => clearInterval(timer);
  }, [router]);
  return null;
}
