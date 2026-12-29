import type { Metadata } from "next";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import "./globals.css";

export const metadata: Metadata = { title: { default: "AuthReins ZTG", template: "%s · AuthReins" }, robots: { index: false } };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`scroll-pt-28 ${GeistSans.variable} ${GeistMono.variable}`}>
      <body className="min-h-dvh bg-background text-[14.5px] leading-relaxed text-foreground antialiased selection:bg-ring-soft selection:text-primary">{children}</body>
    </html>
  );
}
