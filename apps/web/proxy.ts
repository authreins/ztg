import { NextResponse, type NextRequest } from "next/server";
import { controlURL } from "@authreins/console/lib/control-url";

// Forwards the API to ztg-control, so that the session cookie belongs to the console's own
// address. This is not next.config's rewrites, because those are fixed at build time.
//
// Nothing here checks the sign-in: every page and ztg-control do that themselves.
export function proxy(request: NextRequest) {
  const { pathname, search } = request.nextUrl;
  if (pathname.startsWith("/api/v1/")) {
    return NextResponse.rewrite(new URL(pathname + search, controlURL()));
  }

  const dev = process.env.NODE_ENV === "development";
  const nonce = btoa(crypto.randomUUID());
  const policy = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' ${dev ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self' data:",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    // Another site must not be able to put an Approve button under someone's cursor.
    "frame-ancestors 'none'",
  ].join("; ");
  // Next.js reads the nonce for its own scripts from the request.
  const headers = new Headers(request.headers);
  headers.set("Content-Security-Policy", policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  return response;
}

export const config = { matcher: "/((?!_next/static|_next/image|icon.svg).*)" };
