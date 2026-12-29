"use client";

import { useState } from "react";
import { Button } from "@/components/button";

export function Copy({ text, label = "Copy", look }: { text: string; label?: string; look?: "primary" }) {
  const [said, setSaid] = useState("");
  return (
    <Button
      look={look}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setSaid("Copied");
        } catch {
          setSaid("Select it and copy it yourself"); // a page without https may not use the clipboard
        }
        setTimeout(() => setSaid(""), 2500);
      }}
    >
      <span role="status">{said || label}</span>
    </Button>
  );
}
