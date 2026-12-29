"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/button";
import { post, type ApiError } from "@/lib/api";

export function SignOut() {
  const router = useRouter();
  const [error, setError] = useState<ApiError | null>(null);
  return (
    <>
      <Button
        onClick={async () => {
          const failed = await post("auth/logout");
          if (failed) setError(failed);
          else router.refresh(); // the page then sees that the session is gone and redirects
        }}
      >
        Sign out
      </Button>
      {error && (
        <p role="alert" className="w-full rounded-[14px] bg-destructive-soft px-4 py-3">
          You are still signed in. {error.message}
        </p>
      )}
    </>
  );
}
